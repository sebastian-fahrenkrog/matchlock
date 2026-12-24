//go:build linux

package main

import (
	"errors"
	"os"
	"strings"

	"github.com/jingkaihe/matchlock/internal/errx"
	"golang.org/x/sys/unix"
)

// Protected paths (matchlock --rootfs-protect) are reset on every start of
// a persistent upper: whatever the guest left for them in the raw upper
// layer is removed before the overlay is mounted, so the image shows through
// again. That covers files and directories the guest put there, whiteouts
// that hide the image's entry, and opaque or redirect markers on the parent
// directories that hide or reroute the image's directory. A parent the guest
// replaced with a non-directory (symlink, file, whiteout) is removed too,
// because it hides everything below it. Before anything is removed, the
// immutable and append-only inode flags are cleared on the entries and on
// the parent chain (chattr +i would otherwise make the layer unbootable), and
// every directory of the parent chain is reset to root:root, without group
// and world write, without POSIX ACLs.
//
// This is in-guest hygiene for a guest that has root, not a boundary: the
// guest can still reach the same effect through anything the protected
// programs read at run time.

// bootstrapProtectListPath is where the host puts the list on the bootstrap
// disk (pkg/sandbox, bootstrapProtectGuestPath): one pattern per line.
const bootstrapProtectListPath = "/matchlock/protect"

// overlayDirXattrs hide or reroute a directory's lower counterpart.
var overlayDirXattrs = []string{
	"trusted.overlay.opaque",
	"trusted.overlay.redirect",
}

// posixACLXattrs grant access beyond the mode bits.
var posixACLXattrs = []string{
	"system.posix_acl_access",
	"system.posix_acl_default",
}

// Inode flags from linux/fs.h that forbid unlinking (x/sys/unix lacks them).
const (
	fsImmutableFl = 0x00000010 // FS_IMMUTABLE_FL
	fsAppendFl    = 0x00000020 // FS_APPEND_FL
)

// readProtectList reads the pattern list; a missing file means none.
func readProtectList(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errx.With(ErrProtectPaths, " read %s: %w", path, err)
	}
	var patterns []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, _, err := splitProtectPattern(line); err != nil {
			return nil, err
		}
		patterns = append(patterns, line)
	}
	return patterns, nil
}

// splitProtectPattern checks a pattern and returns its parent components and
// its last element. Patterns are absolute, clean, and may carry one "*", only
// at the end of the last element.
func splitProtectPattern(pattern string) ([]string, string, error) {
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "\x00\n") {
		return nil, "", errx.With(ErrProtectPaths, ": invalid pattern %q", pattern)
	}
	parts := strings.Split(strings.Trim(pattern, "/"), "/")
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, "", errx.With(ErrProtectPaths, ": invalid pattern %q", pattern)
		}
		star := strings.Index(p, "*")
		last := i == len(parts)-1
		if star >= 0 && (!last || star != len(p)-1 || p == "*") {
			return nil, "", errx.With(ErrProtectPaths, ": %q: '*' only at the end of the last element, after a prefix", pattern)
		}
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

// resetProtectedPaths removes the guest's traces of every pattern from the
// raw upper directory upperDir. The overlay must not be mounted yet.
func resetProtectedPaths(upperDir string, patterns []string) error {
	for _, pattern := range patterns {
		if err := resetProtectedPath(upperDir, pattern); err != nil {
			return err
		}
	}
	return nil
}

func resetProtectedPath(upperDir, pattern string) error {
	parents, last, err := splitProtectPattern(pattern)
	if err != nil {
		return err
	}
	dirfd, err := unix.Open(upperDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errx.With(ErrProtectPaths, " open %s: %w", upperDir, err)
	}
	defer func() { unix.Close(dirfd) }()
	if err := resetParentDir(dirfd); err != nil {
		return errx.With(ErrProtectPaths, " %s: upper root: %w", pattern, err)
	}

	for _, comp := range parents {
		next, err := openDirNoFollow(dirfd, comp)
		switch {
		case err == nil:
		case errors.Is(err, unix.ENOENT):
			// The upper has nothing at or below this point: the image shows.
			return nil
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			// Symlink, file or whiteout instead of a directory hides the
			// image's whole subtree; remove it and the image shows again.
			if err := removeTreeNoFollow(dirfd, comp); err != nil {
				return errx.With(ErrProtectPaths, " %s: remove %s: %w", pattern, comp, err)
			}
			return nil
		default:
			return errx.With(ErrProtectPaths, " %s: open %s: %w", pattern, comp, err)
		}
		if err := resetParentDir(next); err != nil {
			unix.Close(next)
			return errx.With(ErrProtectPaths, " %s: %s: %w", pattern, comp, err)
		}
		unix.Close(dirfd)
		dirfd = next
	}

	names, err := matchEntries(dirfd, last)
	if err != nil {
		return errx.With(ErrProtectPaths, " %s: %w", pattern, err)
	}
	for _, name := range names {
		if err := removeTreeNoFollow(dirfd, name); err != nil {
			return errx.With(ErrProtectPaths, " %s: remove %s: %w", pattern, name, err)
		}
	}
	return nil
}

// matchEntries lists the entries of dirfd that match last ("name" exactly or
// "prefix*").
func matchEntries(dirfd int, last string) ([]string, error) {
	if !strings.HasSuffix(last, "*") {
		var st unix.Stat_t
		err := unix.Fstatat(dirfd, last, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return []string{last}, nil
	}
	prefix := strings.TrimSuffix(last, "*")
	all, err := readDirNames(dirfd)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range all {
		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}
	return names, nil
}

// removeTreeNoFollow removes name below dirfd; a directory is emptied
// recursively, never following a symlink. Immutable and append-only flags
// are cleared first on regular files and directories; other types (symlinks,
// whiteouts, device nodes) cannot be opened for that without side effects.
func removeTreeNoFollow(dirfd int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return removeDirNoFollow(dirfd, name)
	case unix.S_IFREG:
		if err := clearFileFlags(dirfd, name); err != nil {
			return err
		}
	}
	if err := unix.Unlinkat(dirfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func removeDirNoFollow(dirfd int, name string) error {
	child, err := openDirNoFollow(dirfd, name)
	if err != nil {
		return err
	}
	err = clearInodeFlags(child)
	if err == nil {
		var entries []string
		entries, err = readDirNames(child)
		for _, e := range entries {
			if err != nil {
				break
			}
			err = removeTreeNoFollow(child, e)
		}
	}
	unix.Close(child)
	if err != nil {
		return err
	}
	return unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
}

// clearFileFlags clears the flags of a regular file. O_NONBLOCK keeps a FIFO
// swapped in after the stat from blocking; openat2 refuses symlinks.
func clearFileFlags(dirfd int, name string) error {
	fd, err := unix.Openat2(dirfd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: resolveBeneath,
	})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return clearInodeFlags(fd)
}

// clearInodeFlags drops FS_IMMUTABLE_FL and FS_APPEND_FL. A filesystem
// without inode flags has none to drop.
func clearInodeFlags(fd int) error {
	flags, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil
	}
	if err != nil {
		return err
	}
	if flags&(fsImmutableFl|fsAppendFl) == 0 {
		return nil
	}
	return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, int(flags&^(fsImmutableFl|fsAppendFl)))
}

// resetParentDir prepares one directory of the parent chain: flags off,
// overlay markers off, POSIX ACLs off, root:root, no group or world write.
func resetParentDir(fd int) error {
	if err := clearInodeFlags(fd); err != nil {
		return err
	}
	if err := clearOverlayDirXattrs(fd); err != nil {
		return err
	}
	if err := removeXattrsIfPresent(fd, posixACLXattrs); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Gid != 0 {
		if err := chownRoot(fd); err != nil {
			return err
		}
	}
	mode := st.Mode & 0o7777
	if mode&0o022 == 0 {
		return nil
	}
	return unix.Fchmod(fd, mode&^0o022)
}

func openDirNoFollow(dirfd int, name string) (int, error) {
	return unix.Openat2(dirfd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: resolveBeneath,
	})
}

// readDirNames lists a directory through a duplicate of dirfd, so the
// caller's fd and its offset stay untouched.
func readDirNames(dirfd int) ([]string, error) {
	dup, err := unix.Openat2(dirfd, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: resolveBeneath,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), ".")
	defer f.Close()
	return f.Readdirnames(-1)
}

// clearOverlayDirXattrs removes the markers that are present. trusted.*
// attributes are only visible with CAP_SYS_ADMIN, which PID 1 has; reading
// first keeps an unprivileged caller (the tests) from failing on EPERM for an
// attribute that is not there.
func clearOverlayDirXattrs(fd int) error {
	return removeXattrsIfPresent(fd, overlayDirXattrs)
}

func removeXattrsIfPresent(fd int, names []string) error {
	buf := make([]byte, 256)
	for _, name := range names {
		_, err := unix.Fgetxattr(fd, name, buf)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
			continue
		}
		if err != nil && !errors.Is(err, unix.ERANGE) {
			return err
		}
		if err := unix.Fremovexattr(fd, name); err != nil && !errors.Is(err, unix.ENODATA) {
			return err
		}
	}
	return nil
}

// ensureUpperDirsNoFollow creates upper/ and work/ in the mounted upper
// filesystem and checks that both are real directories. A persistent upper
// comes back from the guest, which can put a symlink there; following it
// would let the overlay write wherever it points. Nothing else runs yet, so
// the overlay mount can use the checked paths.
func ensureUpperDirsNoFollow(upperMount string) error {
	rootfd, err := unix.Open(upperMount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errx.With(ErrOverlaySetup, " open %s: %w", upperMount, err)
	}
	defer unix.Close(rootfd)
	for _, name := range []string{"upper", "work"} {
		if err := unix.Mkdirat(rootfd, name, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return errx.With(ErrOverlaySetup, " mkdir %s/%s: %w", upperMount, name, err)
		}
		fd, err := openDirNoFollow(rootfd, name)
		if err != nil {
			return errx.With(ErrOverlaySetup, " %s/%s is not a plain directory: %w", upperMount, name, err)
		}
		unix.Close(fd)
	}
	return nil
}
