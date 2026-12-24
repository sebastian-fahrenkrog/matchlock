//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/jingkaihe/matchlock/internal/errx"
	"golang.org/x/sys/unix"
)

// With a persistent overlay upper (matchlock --rootfs-upper) the host never
// writes into the upper image: it would have to parse a filesystem the guest
// may have crafted. Instead PID 1, which always starts from the fresh,
// host-written bootstrap disk (root=/dev/vda, init=/init), carries the
// runtime itself: before the overlay is mounted it reads its own binary and
// the run's CA from the bootstrap disk, and right after pivot_root, before
// any guest process runs, it puts them in place in the merged root. Every
// path is resolved without following symlinks; whatever the guest left in
// the way is replaced, never written through.
const (
	// bootstrapCACertPath is where the host puts this run's CA on the
	// bootstrap disk (see pkg/sandbox, bootstrapCACertGuestPath).
	bootstrapCACertPath = "/matchlock/ca.crt"
	// guestCACertPath is where the guest expects the CA.
	guestCACertPath = "/etc/ssl/certs/matchlock-ca.crt"
	// guestInitPath is the guest-init copy next to guest-agent/guest-fused.
	guestInitPath = "/opt/matchlock/guest-init"

	resolveBeneath = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
)

// runtimePayload is what PID 1 installs into a persistent upper.
type runtimePayload struct {
	GuestInit []byte
	CACert    []byte   // nil when the run has no interception
	Protect   []string // --rootfs-protect patterns, reset before the overlay mount
}

// readRuntimePayload reads the payload from the bootstrap root. It must run
// before setupOverlayRoot, while / is still the bootstrap disk.
func readRuntimePayload(selfPath, caPath string) (*runtimePayload, error) {
	self, err := os.ReadFile(selfPath)
	if err != nil {
		return nil, errx.With(ErrRuntimeInstall, " read %s: %w", selfPath, err)
	}
	p := &runtimePayload{GuestInit: self}
	ca, err := os.ReadFile(caPath)
	switch {
	case err == nil:
		p.CACert = ca
	case !errors.Is(err, os.ErrNotExist):
		return nil, errx.With(ErrRuntimeInstall, " read %s: %w", caPath, err)
	}
	return p, nil
}

// installRuntimePayload puts the payload into the tree below rootDir ("/"
// after pivot_root). Without a CA a stale one from an earlier run is removed.
func installRuntimePayload(rootDir string, p *runtimePayload) error {
	for _, path := range []string{guestInitPath, guestAgentPath, guestFusedPath} {
		if err := replaceFileBeneath(rootDir, path, p.GuestInit, 0o755); err != nil {
			return err
		}
	}
	if p.CACert != nil {
		return replaceFileBeneath(rootDir, guestCACertPath, p.CACert, 0o644)
	}
	return removeFileBeneath(rootDir, guestCACertPath)
}

// replaceFileBeneath writes data to rootDir/path without following any
// symlink. Missing parent directories are created; a parent that is not a
// directory (symlink, file, device) is removed and recreated. The file is
// written under a temporary name and renamed over the target, so a symlink,
// file or empty directory at the target is replaced, not written through.
func replaceFileBeneath(rootDir, path string, data []byte, mode uint32) error {
	dirfd, name, err := openParentBeneath(rootDir, path, true)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)

	tmp := "." + name + ".matchlock-new"
	_ = unix.Unlinkat(dirfd, tmp, 0)
	fd, err := unix.Openat2(dirfd, tmp, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    uint64(mode),
		Resolve: resolveBeneath,
	})
	if err != nil {
		return errx.With(ErrRuntimeInstall, " create %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return errx.With(ErrRuntimeInstall, " write %s: %w", path, err)
	}
	// PID 1 is root; the check only lets the tests run unprivileged.
	if err := chownRoot(fd); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return errx.With(ErrRuntimeInstall, " chown %s: %w", path, err)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return errx.With(ErrRuntimeInstall, " chmod %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return errx.With(ErrRuntimeInstall, " close %s: %w", path, err)
	}

	err = unix.Renameat(dirfd, tmp, dirfd, name)
	if errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
		// The target is a directory. An empty one is removed; a non-empty
		// one fails the boot rather than being walked.
		if rmErr := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); rmErr == nil {
			err = unix.Renameat(dirfd, tmp, dirfd, name)
		}
	}
	if err != nil {
		_ = unix.Unlinkat(dirfd, tmp, 0)
		return errx.With(ErrRuntimeInstall, " replace %s: %w", path, err)
	}
	return nil
}

// removeFileBeneath unlinks rootDir/path without following symlinks. A
// missing file or parent is fine; nothing is created.
func removeFileBeneath(rootDir, path string) error {
	dirfd, name, err := openParentBeneath(rootDir, path, false)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	err = unix.Unlinkat(dirfd, name, 0)
	if errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EPERM) {
		err = unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
	}
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return errx.With(ErrRuntimeInstall, " remove %s: %w", path, err)
	}
	return nil
}

// openParentBeneath walks the directories of path below rootDir one
// component at a time and returns an fd of the last one plus the file name.
// With create, a missing directory is made and anything that is not a
// directory is removed and replaced by one. Without create, such a component
// ends the walk with ENOENT.
func openParentBeneath(rootDir, path string, create bool) (int, string, error) {
	clean := filepath.Clean("/" + path)
	dir, name := filepath.Split(clean)
	if name == "" || name == "." || name == ".." {
		return -1, "", errx.With(ErrRuntimeInstall, " invalid path %q", path)
	}

	dirfd, err := unix.Open(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", errx.With(ErrRuntimeInstall, " open %s: %w", rootDir, err)
	}
	for _, comp := range strings.Split(strings.Trim(dir, "/"), "/") {
		if comp == "" {
			continue
		}
		next, err := openDirBeneath(dirfd, comp, create)
		_ = unix.Close(dirfd)
		if err != nil {
			if !create && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) {
				return -1, "", unix.ENOENT
			}
			return -1, "", errx.With(ErrRuntimeInstall, " directory %s of %s: %w", comp, path, err)
		}
		dirfd = next
	}
	return dirfd, name, nil
}

func openDirBeneath(dirfd int, comp string, create bool) (int, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: resolveBeneath,
	}
	fd, err := unix.Openat2(dirfd, comp, how)
	if err == nil || !create {
		return fd, err
	}
	switch {
	case errors.Is(err, unix.ENOENT):
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		// A symlink or a non-directory where a directory belongs.
		if rmErr := unix.Unlinkat(dirfd, comp, 0); rmErr != nil {
			return -1, rmErr
		}
	default:
		return -1, err
	}
	if err := unix.Mkdirat(dirfd, comp, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	return unix.Openat2(dirfd, comp, how)
}

func chownRoot(fd int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return unix.Fchown(fd, 0, 0)
}
