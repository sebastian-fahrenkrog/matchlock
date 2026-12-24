//go:build darwin || linux

package sandbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/internal/guestcap"
)

// guestCACertPath is where the per-run interception CA lives in the upper image.
const guestCACertPath = "/upper/etc/ssl/certs/matchlock-ca.crt"

// bootstrapCACertGuestPath is where the CA goes on the bootstrap disk when the
// upper is persistent. guest-init reads it from there before mounting the
// overlay (cmd/guest-init, bootstrapCACertPath).
const bootstrapCACertGuestPath = "/matchlock/ca.crt"

// bootstrapProtectGuestPath carries the --rootfs-protect patterns, one per
// line, to guest-init (cmd/guest-init, bootstrapProtectListPath).
const bootstrapProtectGuestPath = "/matchlock/protect"

// upperDisk is the writable overlay upper image of one VM.
//
// Without a persistent path it is a fresh image in the VM's state directory
// that is removed again on release. With a persistent path (--rootfs-upper)
// the image survives the VM: release never deletes it, and an exclusive flock
// on the sibling file "<image>.lock" keeps a second VM from attaching the same
// image while this one runs. The image itself is neither locked nor kept
// open: Virtualization.framework takes its own exclusive lock when it attaches
// a writable disk image and refuses the attachment ("The storage device
// attachment is invalid") while another open file description holds one.
//
// The host never reads or writes the filesystem inside a persistent image:
// the guest may have crafted it, and parsing it (debugfs, e2fsck, mount)
// would expose the host's ext4 code to the guest. The image is only created
// and formatted when this call created it, then passed through as a block
// device. Fresh runtime files reach the guest over the bootstrap disk.
type upperDisk struct {
	path       string
	persistent bool

	// protect lists --rootfs-protect patterns guest-init resets in the raw
	// upper layer on every start (persistent only).
	protect []string

	mu   sync.Mutex
	lock *os.File // persistent only: the flock'ed "<image>.lock"
	dev  uint64
	ino  uint64
}

// acquireUpperDisk creates the ephemeral upper image, or opens (creating it on
// first use) and locks the persistent one.
func acquireUpperDisk(ephemeralPath, persistentPath string, sizeMB int64) (*upperDisk, error) {
	if persistentPath == "" {
		if err := createExt4Image(ephemeralPath, sizeMB); err != nil {
			return nil, err
		}
		return &upperDisk{path: ephemeralPath}, nil
	}
	return openPersistentUpper(persistentPath, sizeMB)
}

func openPersistentUpper(path string, sizeMB int64) (*upperDisk, error) {
	if sizeMB <= 0 {
		return nil, errx.With(ErrCreateRootfs, ": invalid size %dMB", sizeMB)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, errx.With(ErrRootfsUpperOpen, " %s: %w", path, err)
	}

	lock, err := lockUpperImage(absPath)
	if err != nil {
		return nil, err
	}
	u := &upperDisk{path: absPath, persistent: true, lock: lock}

	f, created, err := openNoFollow(absPath)
	if err != nil {
		_ = u.release()
		return nil, err
	}
	// The image handle only serves the checks and the first format; it is
	// closed before the hypervisor opens the image by path.
	defer f.Close()
	fail := func(err error) (*upperDisk, error) {
		_ = u.release()
		if created {
			_ = os.Remove(absPath)
		}
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		return fail(errx.With(ErrRootfsUpperOpen, " %s: %w", absPath, err))
	}
	if !info.Mode().IsRegular() {
		return fail(errx.With(ErrRootfsUpperNotRegular, ": %s (%s)", absPath, info.Mode().Type()))
	}
	if err := checkSingleLink(absPath, info); err != nil {
		return fail(err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		u.dev, u.ino = uint64(st.Dev), uint64(st.Ino) //nolint:unconvert // Dev is int32 on darwin
	}

	// Only a file this call created gets a filesystem. An existing image is
	// used as it is, whatever its size; it is never formatted, probed or
	// checked, because its content may come from the guest.
	if !created && info.Size() == 0 {
		return fail(errx.With(ErrRootfsUpperEmpty, ": %s (remove it so matchlock can create it)", absPath))
	}
	if created {
		if err := f.Truncate(sizeMB * 1024 * 1024); err != nil {
			return fail(errx.With(ErrCreateRootfs, ": truncate %s: %w", absPath, err))
		}
		if err := formatExt4Image(absPath); err != nil {
			return fail(err)
		}
	}
	if err := u.verify(); err != nil {
		return fail(err)
	}
	return u, nil
}

// upperLockSuffix names the lock file next to a persistent upper image.
const upperLockSuffix = ".lock"

// lockUpperImage takes the exclusive, non-blocking flock on "<image>.lock",
// created with mode 0600 when missing. The lock file must be a regular file
// with a single link and is never followed through a symlink; it stays on
// disk after release, so a waiting second VM never locks a removed inode.
func lockUpperImage(imagePath string) (*os.File, error) {
	lockPath := imagePath + upperLockSuffix
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, classifyOpenError(lockPath, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errx.With(ErrRootfsUpperOpen, " %s: %w", lockPath, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errx.With(ErrRootfsUpperNotRegular, ": %s (%s)", lockPath, info.Mode().Type())
	}
	if err := checkSingleLink(lockPath, info); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errx.With(ErrRootfsUpperInUse, ": %s", imagePath)
		}
		return nil, errx.With(ErrRootfsUpperOpen, " flock %s: %w", lockPath, err)
	}
	return f, nil
}

// openNoFollow opens path read-write without following a symlink in its last
// component, creating it exclusively when it does not exist.
func openNoFollow(path string) (*os.File, bool, error) {
	const flags = os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0)
	if err == nil {
		return f, false, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, true, nil
		}
	}
	return nil, false, classifyOpenError(path, err)
}

func classifyOpenError(path string, err error) error {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, os.ErrExist) {
		if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return errx.With(ErrRootfsUpperSymlink, ": %s", path)
		}
	}
	if errors.Is(err, syscall.EISDIR) {
		return errx.With(ErrRootfsUpperNotRegular, ": %s (directory)", path)
	}
	return errx.With(ErrRootfsUpperOpen, " %s: %w", path, err)
}

// verify checks that the path still names the regular file checked when the
// lock was taken, with no second hard link, so the hypervisor, which opens it by
// path, sees the same inode and no other name reaches it. A no-op for the
// ephemeral image.
func (u *upperDisk) verify() error {
	if !u.persistent {
		return nil
	}
	info, err := os.Lstat(u.path)
	if err != nil {
		return errx.With(ErrRootfsUpperChanged, ": %s: %w", u.path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errx.With(ErrRootfsUpperSymlink, ": %s", u.path)
	}
	if !info.Mode().IsRegular() {
		return errx.With(ErrRootfsUpperNotRegular, ": %s", u.path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != u.dev || uint64(st.Ino) != u.ino { //nolint:unconvert // Dev is int32 on darwin
		return errx.With(ErrRootfsUpperChanged, ": %s", u.path)
	}
	return checkSingleLink(u.path, info)
}

// checkSingleLink refuses an image with more than one hard link: another
// name for the same inode could sit somewhere the lock and the symlink checks
// do not cover, for example inside a directory the VM mounts.
func checkSingleLink(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errx.With(ErrRootfsUpperOpen, " %s: no stat data", path)
	}
	if n := uint64(st.Nlink); n != 1 { //nolint:unconvert // Nlink is uint16 on darwin
		return errx.With(ErrRootfsUpperHardLinked, ": %s has %d links", path, n)
	}
	return nil
}

// release gives the disk up: the ephemeral image is removed, the persistent
// one only unlocked and closed. Safe to call more than once.
func (u *upperDisk) release() error {
	if u == nil {
		return nil
	}
	if !u.persistent {
		if err := os.Remove(u.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lock == nil {
		return nil
	}
	_ = syscall.Flock(int(u.lock.Fd()), syscall.LOCK_UN)
	err := u.lock.Close()
	u.lock = nil
	return err
}

// refreshRuntimeFiles gets what must never come from a previous run to the
// guest: fresh guest-init binaries and, when interception is on, this run's
// CA certificate.
//
// The ephemeral upper is fresh, so the files go into it as before. A
// persistent upper is not touched at all: the CA goes onto the bootstrap disk
// (host-created on every start, never read back), and guest-init, which runs
// from that disk as PID 1, installs itself and the CA into the merged root
// before any guest process starts (kernel argument
// matchlock.overlay.persistent=1). Without a CA guest-init removes a stale one.
func (u *upperDisk) refreshRuntimeFiles(bootstrapPath string, caCertPEM []byte) error {
	if u.persistent {
		if caCertPEM != nil {
			if err := injectConfigFileIntoRootfs(bootstrapPath, bootstrapCACertGuestPath, caCertPEM); err != nil {
				return errx.Wrap(ErrInjectCACert, err)
			}
		}
		if len(u.protect) > 0 {
			list := []byte(strings.Join(u.protect, "\n") + "\n")
			if err := injectConfigFileIntoRootfs(bootstrapPath, bootstrapProtectGuestPath, list); err != nil {
				return errx.Wrap(ErrPrepareBootstrapRoot, err)
			}
		}
		return u.verify()
	}
	if err := prepareOverlayUpperRootfs(u.path); err != nil {
		return errx.Wrap(ErrPrepareRootfs, err)
	}
	if caCertPEM != nil {
		if err := injectConfigFileIntoRootfs(u.path, guestCACertPath, caCertPEM); err != nil {
			return errx.Wrap(ErrInjectCACert, err)
		}
	}
	return nil
}

// checkPersistentUpperConfig runs before anything is created for a VM with a
// persistent upper: the protect patterns must be valid, and the guest-init
// that will boot must declare guestcap.PersistentUpper. An older guest-init
// ignores matchlock.overlay.persistent=1 and would run the binaries stored in
// a reused upper.
func checkPersistentUpperConfig(persistentPath string, protect []string, guestInitPath string) error {
	if persistentPath == "" {
		if len(protect) > 0 {
			return errx.With(ErrRootfsProtect, ": --rootfs-protect needs --rootfs-upper")
		}
		return nil
	}
	if err := validateProtectPatterns(protect); err != nil {
		return err
	}
	return requireGuestInitCapability(guestInitPath, guestcap.PersistentUpper)
}

// requireGuestInitCapability checks that the guest-init binary at path
// carries the capability marker.
func requireGuestInitCapability(path, marker string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return errx.With(ErrGuestInitUnsupported, ": read guest-init at %s: %w", path, err)
	}
	if !bytes.Contains(data, []byte(marker)) {
		return errx.With(ErrGuestInitUnsupported, ": guest-init at %s lacks %q; build guest-init from this fork (cmd/guest-init)", path, marker)
	}
	return nil
}

// validateProtectPatterns mirrors guest-init's check: absolute, clean, no
// newline, one "*" only at the end of the last element, after a prefix.
func validateProtectPatterns(patterns []string) error {
	for _, p := range patterns {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\n\r") {
			return errx.With(ErrRootfsProtect, ": invalid pattern %q", p)
		}
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		for i, part := range parts {
			if part == "" || part == "." || part == ".." {
				return errx.With(ErrRootfsProtect, ": invalid pattern %q", p)
			}
			star := strings.Index(part, "*")
			if star >= 0 && (i != len(parts)-1 || star != len(part)-1 || part == "*") {
				return errx.With(ErrRootfsProtect, ": %q: '*' only at the end of the last element, after a prefix", p)
			}
		}
	}
	return nil
}
