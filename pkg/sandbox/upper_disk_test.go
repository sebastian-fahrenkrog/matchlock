//go:build darwin || linux

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireE2fsprogs(t *testing.T) {
	t.Helper()
	if !hasDebugfs() || !hasMkfsExt4() {
		t.Skip("debugfs or mkfs.ext4 not available")
	}
	if _, err := exec.LookPath("mke2fs"); err != nil {
		t.Skip("mke2fs not available")
	}
}

func fakeGuestInit(t *testing.T, content string) {
	t.Helper()
	guestInit := filepath.Join(t.TempDir(), "guest-init")
	require.NoError(t, os.WriteFile(guestInit, []byte(content), 0o755))
	t.Setenv("MATCHLOCK_GUEST_INIT", guestInit)
}

func debugfsWrite(t *testing.T, rootfs string, commands ...string) {
	t.Helper()
	cmd := exec.Command("debugfs", "-w", rootfs)
	cmd.Stdin = strings.NewReader(strings.Join(commands, "\n"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "debugfs: %s", out)
}

func TestUpperDiskEphemeralIsRemovedOnRelease(t *testing.T) {
	requireE2fsprogs(t)
	path := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk(path, "", 16)
	require.NoError(t, err)
	assert.False(t, u.persistent)
	assert.Equal(t, path, u.path)
	require.FileExists(t, path)

	require.NoError(t, u.release())
	assert.NoFileExists(t, path)
}

func TestUpperDiskPersistentCreatedOnFirstUse(t *testing.T) {
	requireE2fsprogs(t)
	dir := t.TempDir()
	ephemeral := filepath.Join(dir, "state", "upper.ext4")
	persistent := filepath.Join(dir, "project-upper.ext4")

	u, err := acquireUpperDisk(ephemeral, persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })

	assert.True(t, u.persistent)
	assert.Equal(t, persistent, u.path)
	assert.NoFileExists(t, ephemeral, "no ephemeral image when a persistent one is used")

	info, err := os.Stat(persistent)
	require.NoError(t, err)
	assert.Equal(t, int64(16*1024*1024), info.Size())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	out, err := debugfsStatOutput(persistent, "/")
	require.NoError(t, err)
	assert.Contains(t, out, "Type: directory", "image must carry an ext4 filesystem")
}

func TestUpperDiskPersistentSurvivesReleaseAndIsReused(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	require.NoError(t, injectConfigFileIntoRootfs(persistent, "/upper/usr/local/bin/tool", []byte("installed by apt")))
	require.NoError(t, u.release())
	require.NoError(t, u.release(), "release is idempotent")
	require.FileExists(t, persistent, "release must never delete a persistent upper")

	// Reuse ignores the requested size and keeps the content.
	u2, err := acquireUpperDisk("", persistent, 32)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u2.release() })
	assert.Equal(t, "installed by apt", debugfsCat(t, persistent, "/upper/usr/local/bin/tool"))
	info, err := os.Stat(persistent)
	require.NoError(t, err)
	assert.Equal(t, int64(16*1024*1024), info.Size())
}

func TestUpperDiskPersistentEmptyFileIsFormatted(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")
	require.NoError(t, os.WriteFile(persistent, nil, 0o600))

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })

	out, err := debugfsStatOutput(persistent, "/")
	require.NoError(t, err)
	assert.Contains(t, out, "Type: directory")
}

func TestUpperDiskPersistentSecondVMIsRefused(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)

	_, err = acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperInUse)
	assert.Contains(t, err.Error(), persistent)
	require.FileExists(t, persistent, "a refused second VM must not remove the image")

	require.NoError(t, u.release())
	u2, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err, "the image is usable again once the first VM let go")
	require.NoError(t, u2.release())
}

func TestUpperDiskPersistentRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.ext4")
	require.NoError(t, os.WriteFile(target, []byte("not touched"), 0o600))

	link := filepath.Join(dir, "upper.ext4")
	require.NoError(t, os.Symlink(target, link))
	_, err := acquireUpperDisk("", link, 16)
	require.ErrorIs(t, err, ErrRootfsUpperSymlink)

	dangling := filepath.Join(dir, "dangling.ext4")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing.ext4"), dangling))
	_, err = acquireUpperDisk("", dangling, 16)
	require.ErrorIs(t, err, ErrRootfsUpperSymlink)
	assert.NoFileExists(t, filepath.Join(dir, "missing.ext4"), "a dangling link must not be followed to create its target")

	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "not touched", string(got))
}

func TestUpperDiskPersistentRefusesNonRegular(t *testing.T) {
	dir := t.TempDir()

	sub := filepath.Join(dir, "a-directory")
	require.NoError(t, os.Mkdir(sub, 0o700))
	_, err := acquireUpperDisk("", sub, 16)
	require.ErrorIs(t, err, ErrRootfsUpperNotRegular)

	fifo := filepath.Join(dir, "a-fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	_, err = acquireUpperDisk("", fifo, 16)
	require.ErrorIs(t, err, ErrRootfsUpperNotRegular)
}

func TestUpperDiskVerifyDetectsReplacement(t *testing.T) {
	requireE2fsprogs(t)
	dir := t.TempDir()
	persistent := filepath.Join(dir, "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	require.NoError(t, u.verify())

	other := filepath.Join(dir, "other.ext4")
	require.NoError(t, os.WriteFile(other, []byte("x"), 0o600))
	require.NoError(t, os.Rename(other, persistent))
	require.ErrorIs(t, u.verify(), ErrRootfsUpperChanged)

	require.NoError(t, os.Remove(persistent))
	require.NoError(t, os.Symlink(other, persistent))
	require.ErrorIs(t, u.verify(), ErrRootfsUpperSymlink)
}

func TestUpperDiskRefreshReplacesGuestModifiedRuntime(t *testing.T) {
	requireE2fsprogs(t)
	fakeGuestInit(t, "fresh-guest-init")
	persistent := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	require.NoError(t, u.refreshRuntimeFiles([]byte("ca-run-1")))
	require.NoError(t, u.release())

	// What a root guest could leave behind: a modified init, a modified CA,
	// and /opt/matchlock swapped for a symlink to a directory it controls.
	evil := writeHostFile(t, "evil-init")
	debugfsWrite(t, persistent,
		"rm /upper/init",
		"write "+evil+" /upper/init",
		"rm /upper/etc/ssl/certs/matchlock-ca.crt",
		"write "+evil+" /upper/etc/ssl/certs/matchlock-ca.crt",
		"mkdir /upper/evil",
		"write "+evil+" /upper/evil/guest-init",
		"rm /upper/opt/matchlock/guest-init",
		"rm /upper/opt/matchlock/guest-agent",
		"rm /upper/opt/matchlock/guest-fused",
		"rmdir /upper/opt/matchlock",
		"symlink /upper/opt/matchlock /upper/evil",
	)

	u2, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u2.release() })
	require.NoError(t, u2.refreshRuntimeFiles([]byte("ca-run-2")))

	for _, p := range guestRuntimeBinaries {
		assert.Equal(t, "fresh-guest-init", debugfsCat(t, persistent, p), p)
	}
	assert.Equal(t, "ca-run-2", debugfsCat(t, persistent, guestCACertPath))
	out, err := debugfsStatOutput(persistent, "/upper/opt/matchlock")
	require.NoError(t, err)
	assert.Contains(t, out, "Type: directory", "symlink must be replaced by a real directory")
}

func TestUpperDiskRefreshWithoutInterceptionRemovesStaleCA(t *testing.T) {
	requireE2fsprogs(t)
	fakeGuestInit(t, "fresh-guest-init")
	persistent := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	require.NoError(t, u.refreshRuntimeFiles([]byte("ca-run-1")))
	require.NoError(t, u.refreshRuntimeFiles(nil))

	out, err := debugfsStatOutput(persistent, guestCACertPath)
	require.NoError(t, err)
	assert.Contains(t, out, "File not found")
}

func TestUpperDiskRefreshEphemeralKeepsDefaultBehaviour(t *testing.T) {
	requireE2fsprogs(t)
	fakeGuestInit(t, "fresh-guest-init")
	path := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk(path, "", 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	require.NoError(t, u.refreshRuntimeFiles([]byte("ca")))
	assert.Equal(t, "fresh-guest-init", debugfsCat(t, path, "/upper/init"))
	assert.Equal(t, "ca", debugfsCat(t, path, guestCACertPath))
}

func writeHostFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}
