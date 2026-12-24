//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/jingkaihe/matchlock/internal/guestcap"
)

func mkfile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o755))
}

func TestSplitProtectPattern(t *testing.T) {
	parents, last, err := splitProtectPattern("/usr/local/bin/sandburg-*")
	require.NoError(t, err)
	assert.Equal(t, []string{"usr", "local", "bin"}, parents)
	assert.Equal(t, "sandburg-*", last)

	for _, bad := range []string{"", "relative/path", "/a/../b", "/a/./b", "/a//b", "/a*/b", "/a/*", "/a/b*c", "/a/b**", "/a\nb"} {
		_, _, err := splitProtectPattern(bad)
		assert.ErrorIs(t, err, ErrProtectPaths, "%q", bad)
	}
}

func TestReadProtectList(t *testing.T) {
	dir := t.TempDir()
	list, err := readProtectList(filepath.Join(dir, "missing"))
	require.NoError(t, err)
	assert.Nil(t, list)

	p := filepath.Join(dir, "protect")
	require.NoError(t, os.WriteFile(p, []byte("/usr/local/bin/sandburg-*\n\n/etc/sudoers.d/agent\n"), 0o644))
	list, err = readProtectList(p)
	require.NoError(t, err)
	assert.Equal(t, []string{"/usr/local/bin/sandburg-*", "/etc/sudoers.d/agent"}, list)

	require.NoError(t, os.WriteFile(p, []byte("/ok\n/bad/*\n"), 0o644))
	_, err = readProtectList(p)
	require.ErrorIs(t, err, ErrProtectPaths)
}

func TestResetProtectedPathsRemovesGuestEntries(t *testing.T) {
	upper := t.TempDir()
	mkfile(t, upper, "usr/local/bin/sandburg-hook", "guest version")
	mkfile(t, upper, "usr/local/bin/sandburg-other", "guest version")
	mkfile(t, upper, "usr/local/bin/keep-me", "guest tool")
	mkfile(t, upper, "usr/local/bin/sandburg-dir/nested/file", "x")
	mkfile(t, upper, "etc/sudoers.d/agent", "agent ALL=(ALL) NOPASSWD: ALL, plus more")

	require.NoError(t, resetProtectedPaths(upper, []string{"/usr/local/bin/sandburg-*", "/etc/sudoers.d/agent", "/not/in/upper"}))

	for _, gone := range []string{"usr/local/bin/sandburg-hook", "usr/local/bin/sandburg-other", "usr/local/bin/sandburg-dir", "etc/sudoers.d/agent"} {
		assert.NoFileExists(t, filepath.Join(upper, gone), gone)
		assert.NoDirExists(t, filepath.Join(upper, gone), gone)
	}
	assert.FileExists(t, filepath.Join(upper, "usr/local/bin/keep-me"), "only matching entries go")
}

func TestResetProtectedPathsNeverFollowsSymlinks(t *testing.T) {
	upper := t.TempDir()
	outside := t.TempDir()
	mkfile(t, outside, "bin/sandburg-hook", "outside, must stay")
	mkfile(t, outside, "victim", "outside, must stay")

	// A parent that is a symlink hides the image's directory: it is removed
	// itself, nothing behind it is touched.
	require.NoError(t, os.MkdirAll(filepath.Join(upper, "usr", "local"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(outside, "bin"), filepath.Join(upper, "usr", "local", "bin")))
	// The protected entry is a symlink: removed as a link.
	require.NoError(t, os.MkdirAll(filepath.Join(upper, "etc", "sudoers.d"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(outside, "victim"), filepath.Join(upper, "etc", "sudoers.d", "agent")))
	// A directory inside a removed tree that links out.
	require.NoError(t, os.MkdirAll(filepath.Join(upper, "opt", "sandburg-x"), 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(upper, "opt", "sandburg-x", "link")))

	require.NoError(t, resetProtectedPaths(upper, []string{"/usr/local/bin/sandburg-*", "/etc/sudoers.d/agent", "/opt/sandburg-*"}))

	_, err := os.Lstat(filepath.Join(upper, "usr", "local", "bin"))
	assert.True(t, errors.Is(err, os.ErrNotExist), "symlinked parent must be removed")
	_, err = os.Lstat(filepath.Join(upper, "etc", "sudoers.d", "agent"))
	assert.True(t, errors.Is(err, os.ErrNotExist))
	assert.NoDirExists(t, filepath.Join(upper, "opt", "sandburg-x"))
	assert.FileExists(t, filepath.Join(outside, "bin", "sandburg-hook"))
	assert.FileExists(t, filepath.Join(outside, "victim"))
}

func TestResetProtectedPathsFileInPlaceOfParent(t *testing.T) {
	upper := t.TempDir()
	mkfile(t, upper, "usr/local/bin", "a file hiding the image's directory")
	require.NoError(t, resetProtectedPaths(upper, []string{"/usr/local/bin/sandburg-*"}))
	assert.NoFileExists(t, filepath.Join(upper, "usr/local/bin"))
}

func TestResetProtectedPathsWhiteoutsAndOpaque(t *testing.T) {
	upper := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(upper, "usr", "local", "bin"), 0o755))

	// Whiteout: a 0/0 character device hides the image's file.
	whiteout := filepath.Join(upper, "usr", "local", "bin", "sandburg-hook")
	if err := unix.Mknod(whiteout, unix.S_IFCHR, 0); err != nil {
		t.Skipf("mknod not permitted here: %v", err)
	}
	// Whiteout in place of a parent directory.
	require.NoError(t, os.MkdirAll(filepath.Join(upper, "opt"), 0o755))
	require.NoError(t, unix.Mknod(filepath.Join(upper, "opt", "sandburg"), unix.S_IFCHR, 0))

	opaqueSet := true
	for _, d := range []string{"usr", "usr/local", "usr/local/bin"} {
		if err := unix.Setxattr(filepath.Join(upper, d), "trusted.overlay.opaque", []byte("y"), 0); err != nil {
			opaqueSet = false
			break
		}
	}
	_ = unix.Setxattr(upper, "trusted.overlay.opaque", []byte("y"), 0)

	require.NoError(t, resetProtectedPaths(upper, []string{"/usr/local/bin/sandburg-*", "/opt/sandburg/bin/tool"}))

	_, err := os.Lstat(whiteout)
	assert.True(t, errors.Is(err, os.ErrNotExist), "whiteout must be removed")
	_, err = os.Lstat(filepath.Join(upper, "opt", "sandburg"))
	assert.True(t, errors.Is(err, os.ErrNotExist), "whiteout in place of a parent must be removed")

	if !opaqueSet {
		t.Log("trusted xattrs not permitted here; opaque removal not exercised")
		return
	}
	buf := make([]byte, 8)
	for _, d := range []string{".", "usr", "usr/local", "usr/local/bin"} {
		_, err := unix.Getxattr(filepath.Join(upper, d), "trusted.overlay.opaque", buf)
		assert.ErrorIs(t, err, unix.ENODATA, "opaque must be cleared on %s", d)
	}
}

func TestCapabilityMarkersAreDeclared(t *testing.T) {
	assert.Contains(t, guestcap.All, guestcap.PersistentUpper)
}

// setInodeFlags sets flags on path, or skips the test where the filesystem
// or the missing CAP_LINUX_IMMUTABLE does not allow it.
func setInodeFlags(t *testing.T, path string, flags uint32) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	cur, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
	if err == nil {
		err = unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, int(cur|flags))
	}
	if err != nil {
		t.Skipf("cannot set inode flags on %s (needs CAP_LINUX_IMMUTABLE and fs support): %v", path, err)
	}
	t.Cleanup(func() {
		if fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
			_ = clearInodeFlags(fd)
			unix.Close(fd)
		}
	})
}

func TestResetProtectedPathsClearsImmutableAndAppendFlags(t *testing.T) {
	upper := t.TempDir()
	mkfile(t, upper, "usr/local/bin/sandburg-hook", "guest version")
	mkfile(t, upper, "usr/local/bin/sandburg-dir/inner", "guest version")
	mkfile(t, upper, "usr/local/bin/keep-me", "guest tool")

	setInodeFlags(t, filepath.Join(upper, "usr/local/bin/sandburg-hook"), fsImmutableFl)
	setInodeFlags(t, filepath.Join(upper, "usr/local/bin/sandburg-dir/inner"), fsImmutableFl)
	setInodeFlags(t, filepath.Join(upper, "usr/local/bin/sandburg-dir"), fsAppendFl)
	setInodeFlags(t, filepath.Join(upper, "usr/local/bin"), fsAppendFl)
	setInodeFlags(t, filepath.Join(upper, "usr/local"), fsImmutableFl)

	require.NoError(t, resetProtectedPaths(upper, []string{"/usr/local/bin/sandburg-*"}))

	_, err := os.Lstat(filepath.Join(upper, "usr/local/bin/sandburg-hook"))
	assert.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Lstat(filepath.Join(upper, "usr/local/bin/sandburg-dir"))
	assert.True(t, errors.Is(err, os.ErrNotExist))
	assert.FileExists(t, filepath.Join(upper, "usr/local/bin/keep-me"))
	for _, dir := range []string{"usr/local", "usr/local/bin"} {
		fd, err := unix.Open(filepath.Join(upper, dir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		flags, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
		unix.Close(fd)
		require.NoError(t, err)
		assert.Zero(t, flags&(fsImmutableFl|fsAppendFl), dir)
	}
}

// posixACLWithNamedUser is a system.posix_acl_* value (version 2) that gives
// uid 4242 rwx next to user::rwx, group::r-x, mask::rwx, other::r-x.
func posixACLWithNamedUser() []byte {
	entry := func(tag, perm uint16, id uint32) []byte {
		return []byte{byte(tag), byte(tag >> 8), byte(perm), byte(perm >> 8), byte(id), byte(id >> 8), byte(id >> 16), byte(id >> 24)}
	}
	const undefined = 0xffffffff
	acl := []byte{2, 0, 0, 0}
	acl = append(acl, entry(0x01, 7, undefined)...) // ACL_USER_OBJ
	acl = append(acl, entry(0x02, 7, 4242)...)      // ACL_USER
	acl = append(acl, entry(0x04, 5, undefined)...) // ACL_GROUP_OBJ
	acl = append(acl, entry(0x10, 7, undefined)...) // ACL_MASK
	acl = append(acl, entry(0x20, 5, undefined)...) // ACL_OTHER
	return acl
}

func TestResetProtectedPathsHardensParentChain(t *testing.T) {
	upper := t.TempDir()
	mkfile(t, upper, "etc/sudoers.d/agent", "guest version")
	mkfile(t, upper, "etc/sudoers.d/other", "kept")
	chain := []string{"", "etc", "etc/sudoers.d"}
	for _, dir := range chain {
		require.NoError(t, os.Chmod(filepath.Join(upper, dir), 0o777))
	}
	aclDir := filepath.Join(upper, "etc/sudoers.d")
	aclSet := true
	for _, name := range posixACLXattrs {
		if err := unix.Setxattr(aclDir, name, posixACLWithNamedUser(), 0); err != nil {
			t.Logf("no POSIX ACL support here (%v); ACL removal not exercised", err)
			aclSet = false
			break
		}
	}
	root := os.Geteuid() == 0
	if root {
		for _, dir := range chain {
			require.NoError(t, os.Lchown(filepath.Join(upper, dir), 4242, 4242))
		}
	}

	require.NoError(t, resetProtectedPaths(upper, []string{"/etc/sudoers.d/agent"}))

	assert.NoFileExists(t, filepath.Join(upper, "etc/sudoers.d/agent"))
	assert.FileExists(t, filepath.Join(upper, "etc/sudoers.d/other"))
	for _, dir := range chain {
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(filepath.Join(upper, dir), &st))
		assert.Equal(t, uint32(0o755), st.Mode&0o7777, "mode of %q", dir)
		if root {
			assert.Equal(t, uint32(0), st.Uid, "uid of %q", dir)
			assert.Equal(t, uint32(0), st.Gid, "gid of %q", dir)
		}
	}
	if aclSet {
		for _, name := range posixACLXattrs {
			_, err := unix.Getxattr(aclDir, name, make([]byte, 256))
			assert.ErrorIs(t, err, unix.ENODATA, name)
		}
	}
}

func TestEnsureUpperDirsNoFollow(t *testing.T) {
	mount := t.TempDir()
	require.NoError(t, ensureUpperDirsNoFollow(mount))
	assert.DirExists(t, filepath.Join(mount, "upper"))
	assert.DirExists(t, filepath.Join(mount, "work"))
	require.NoError(t, ensureUpperDirsNoFollow(mount), "existing directories are fine")

	for _, name := range []string{"upper", "work"} {
		t.Run(name+" symlink", func(t *testing.T) {
			mount := t.TempDir()
			outside := t.TempDir()
			require.NoError(t, os.Symlink(outside, filepath.Join(mount, name)))
			err := ensureUpperDirsNoFollow(mount)
			require.ErrorIs(t, err, ErrOverlaySetup)
			entries, err := os.ReadDir(outside)
			require.NoError(t, err)
			assert.Empty(t, entries, "nothing created through the link")
		})
		t.Run(name+" file", func(t *testing.T) {
			mount := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(mount, name), nil, 0o644))
			require.ErrorIs(t, ensureUpperDirsNoFollow(mount), ErrOverlaySetup)
		})
	}

	t.Run("mount point symlink", func(t *testing.T) {
		base := t.TempDir()
		link := filepath.Join(base, "upperfs")
		require.NoError(t, os.Symlink(t.TempDir(), link))
		require.ErrorIs(t, ensureUpperDirsNoFollow(link), ErrOverlaySetup)
	})
}
