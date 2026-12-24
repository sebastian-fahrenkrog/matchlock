//go:build darwin || linux

package sandbox

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/jingkaihe/matchlock/internal/errx"
)

// guestCACertPath is where the per-run interception CA lives in the upper image.
const guestCACertPath = "/upper/etc/ssl/certs/matchlock-ca.crt"

// guestRuntimeBinaries are the copies of guest-init prepareOverlayUpperRootfs
// writes into the upper image.
var guestRuntimeBinaries = []string{
	"/upper/init",
	"/upper/opt/matchlock/guest-init",
	"/upper/opt/matchlock/guest-agent",
	"/upper/opt/matchlock/guest-fused",
}

// persistentUpperDirs are the directories the runtime files live in. In a
// reused image the guest (as root) may have turned one into a symlink, a
// whiteout or a file, so that debugfs writes the fresh file somewhere the
// guest does not look. debugfs' rm refuses directories, so "rm, mkdir" leaves
// a real directory alone and replaces anything else with one.
var persistentUpperDirs = []string{
	"/upper/opt",
	"/upper/opt/matchlock",
	"/upper/etc",
	"/upper/etc/ssl",
	"/upper/etc/ssl/certs",
}

// upperDisk is the writable overlay upper image of one VM.
//
// Without a persistent path it is a fresh image in the VM's state directory
// that is removed again on release. With a persistent path (--rootfs-upper)
// the image survives the VM: release never deletes it, and an exclusive flock
// on an open handle keeps a second VM from attaching the same image while
// this one runs.
type upperDisk struct {
	path       string
	persistent bool

	mu   sync.Mutex
	lock *os.File // persistent only: the flock'ed handle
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

	f, created, err := openNoFollow(absPath)
	if err != nil {
		return nil, err
	}
	u := &upperDisk{path: absPath, persistent: true, lock: f}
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
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			// Never remove a file another VM holds, even if this call created it.
			created = false
			return fail(errx.With(ErrRootfsUpperInUse, ": %s", absPath))
		}
		return fail(errx.With(ErrRootfsUpperOpen, " flock %s: %w", absPath, err))
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		u.dev, u.ino = uint64(st.Dev), uint64(st.Ino) //nolint:unconvert // Dev is int32 on darwin
	}

	// A new file, or an empty one created ahead of time, gets a filesystem.
	// An existing image is used as it is, whatever its size.
	if created || info.Size() == 0 {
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

// verify checks that the path still names the regular file this disk holds
// locked, so debugfs and the hypervisor, which open it by path, see the same
// inode. A no-op for the ephemeral image.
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

// refreshRuntimeFiles writes what must never come from a previous run into
// the upper image: fresh guest-init binaries and, when interception is on,
// this run's CA certificate. Without interception a CA left by an earlier run
// is removed, so the guest never trusts a stale one.
//
// For a reused image the parent directories are pinned first and every file
// is read back and compared afterwards, failing closed if the guest found a
// way to keep its own copy.
func (u *upperDisk) refreshRuntimeFiles(caCertPEM []byte) error {
	if u.persistent {
		if err := u.verify(); err != nil {
			return err
		}
		if err := pinRootfsDirs(u.path, persistentUpperDirs); err != nil {
			return errx.Wrap(ErrPrepareRootfs, err)
		}
	}
	if err := prepareOverlayUpperRootfs(u.path); err != nil {
		return errx.Wrap(ErrPrepareRootfs, err)
	}
	if caCertPEM != nil {
		if err := injectConfigFileIntoRootfs(u.path, guestCACertPath, caCertPEM); err != nil {
			return errx.Wrap(ErrInjectCACert, err)
		}
	} else if u.persistent {
		if err := removeFileFromRootfs(u.path, guestCACertPath); err != nil {
			return errx.Wrap(ErrInjectCACert, err)
		}
	}
	if !u.persistent {
		return nil
	}
	if err := u.checkRuntimeFiles(caCertPEM); err != nil {
		return err
	}
	return u.verify()
}

// checkRuntimeFiles reads the runtime files back out of the image and compares
// them with what was written.
func (u *upperDisk) checkRuntimeFiles(caCertPEM []byte) error {
	guestInit, err := os.ReadFile(DefaultGuestInitPath())
	if err != nil {
		return errx.With(ErrGuestInit, ": %w", err)
	}
	want := sha256.Sum256(guestInit)
	for _, guestPath := range guestRuntimeBinaries {
		got, err := catRootfsFile(u.path, guestPath)
		if err != nil {
			return err
		}
		if sha256.Sum256(got) != want {
			return errx.With(ErrRootfsUpperTampered, ": %s in %s", guestPath, u.path)
		}
	}
	if caCertPEM != nil {
		got, err := catRootfsFile(u.path, guestCACertPath)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, caCertPEM) {
			return errx.With(ErrRootfsUpperTampered, ": %s in %s", guestCACertPath, u.path)
		}
	}
	return nil
}

// pinRootfsDirs makes every listed path a real directory (see
// persistentUpperDirs). Parents must come before children.
func pinRootfsDirs(rootfsPath string, dirs []string) error {
	var commands []string
	for _, dir := range dirs {
		commands = append(commands, fmt.Sprintf("rm %s", dir), fmt.Sprintf("mkdir %s", dir))
	}
	cmd := exec.Command("debugfs", "-w", rootfsPath)
	cmd.Stdin = strings.NewReader(strings.Join(commands, "\n"))
	if output, err := cmd.CombinedOutput(); err != nil {
		return errx.With(ErrDebugfs, " pin directories: %w: %s", err, output)
	}
	return nil
}

// catRootfsFile returns a file's content from an ext4 image. debugfs does not
// follow a symlink in the last component, so a link reads as its target text.
func catRootfsFile(rootfsPath, guestPath string) ([]byte, error) {
	cmd := exec.Command("debugfs", "-R", "cat "+guestPath, rootfsPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, errx.With(ErrDebugfs, " cat %s: %w: %s", guestPath, err, stderr.Bytes())
	}
	return stdout.Bytes(), nil
}
