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
// because it hides everything below it.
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
	if err := clearOverlayDirXattrs(dirfd); err != nil {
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
			if err := unix.Unlinkat(dirfd, comp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return errx.With(ErrProtectPaths, " %s: remove %s: %w", pattern, comp, err)
			}
			return nil
		default:
			return errx.With(ErrProtectPaths, " %s: open %s: %w", pattern, comp, err)
		}
		if err := clearOverlayDirXattrs(next); err != nil {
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
// recursively, never following a symlink.
func removeTreeNoFollow(dirfd int, name string) error {
	err := unix.Unlinkat(dirfd, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	if !errors.Is(err, unix.EISDIR) && !errors.Is(err, unix.EPERM) {
		return err
	}
	child, err := openDirNoFollow(dirfd, name)
	if err != nil {
		return err
	}
	entries, err := readDirNames(child)
	if err == nil {
		for _, e := range entries {
			if err = removeTreeNoFollow(child, e); err != nil {
				break
			}
		}
	}
	unix.Close(child)
	if err != nil {
		return err
	}
	return unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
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
	buf := make([]byte, 256)
	for _, name := range overlayDirXattrs {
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
