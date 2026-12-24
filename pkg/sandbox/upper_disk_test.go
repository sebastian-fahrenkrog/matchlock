//go:build darwin || linux

package sandbox

import (
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jingkaihe/matchlock/internal/guestcap"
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

func TestUpperDiskPersistentEmptyExistingFileIsRefused(t *testing.T) {
	persistent := filepath.Join(t.TempDir(), "upper.ext4")
	require.NoError(t, os.WriteFile(persistent, nil, 0o600))

	_, err := acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperEmpty)
	info, statErr := os.Stat(persistent)
	require.NoError(t, statErr)
	assert.Zero(t, info.Size(), "a file matchlock did not create is never formatted")
}

func TestUpperDiskPersistentExistingImageIsNotTouched(t *testing.T) {
	// The host must not parse or write a reused image: its bytes may come
	// from the guest. Garbage that is no filesystem at all must pass through
	// unchanged, and must not trip a probe.
	fakeGuestInit(t, "fresh-guest-init")
	dir := t.TempDir()
	persistent := filepath.Join(dir, "upper.ext4")
	garbage := []byte(strings.Repeat("guest-crafted\x00", 4096))
	require.NoError(t, os.WriteFile(persistent, garbage, 0o600))
	before := sha256.Sum256(garbage)

	bootstrap := filepath.Join(dir, "bootstrap.ext4")
	if hasDebugfs() && hasMkfsExt4() {
		bootstrap = createTestExt4(t, 10)
	}

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	if hasDebugfs() && hasMkfsExt4() {
		require.NoError(t, u.refreshRuntimeFiles(bootstrap, []byte("ca-pem")))
		assert.Equal(t, "ca-pem", debugfsCat(t, bootstrap, bootstrapCACertGuestPath), "CA goes onto the bootstrap disk")
	} else {
		require.NoError(t, u.refreshRuntimeFiles(bootstrap, nil))
	}
	require.NoError(t, u.release())

	after, err := os.ReadFile(persistent)
	require.NoError(t, err)
	assert.Equal(t, before, sha256.Sum256(after), "persistent upper must be byte-for-byte unchanged")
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

func TestUpperDiskPersistentRefreshWithoutCALeavesBootstrapAlone(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")
	bootstrap := createTestExt4(t, 10)

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	require.NoError(t, u.refreshRuntimeFiles(bootstrap, nil))

	out, err := debugfsStatOutput(bootstrap, bootstrapCACertGuestPath)
	require.NoError(t, err)
	assert.Contains(t, out, "File not found", "no CA on the bootstrap disk means guest-init removes a stale one")
	out, err = debugfsStatOutput(persistent, "/upper")
	require.NoError(t, err)
	assert.Contains(t, out, "File not found", "the host writes nothing into a persistent upper, not even on first use")
}

func TestUpperDiskRefreshEphemeralKeepsDefaultBehaviour(t *testing.T) {
	requireE2fsprogs(t)
	fakeGuestInit(t, "fresh-guest-init")
	path := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk(path, "", 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	bootstrap := createTestExt4(t, 10)
	require.NoError(t, u.refreshRuntimeFiles(bootstrap, []byte("ca")))
	assert.Equal(t, "fresh-guest-init", debugfsCat(t, path, "/upper/init"))
	assert.Equal(t, "ca", debugfsCat(t, path, guestCACertPath))
}

func TestUpperDiskPersistentRefusesHardLinks(t *testing.T) {
	requireE2fsprogs(t)
	dir := t.TempDir()
	persistent := filepath.Join(dir, "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	require.NoError(t, u.verify())

	// A second name appearing while the VM is being prepared is caught by
	// the check before the start.
	second := filepath.Join(dir, "second-name.ext4")
	require.NoError(t, os.Link(persistent, second))
	require.ErrorIs(t, u.verify(), ErrRootfsUpperHardLinked)
	require.NoError(t, u.release())

	// An image that already has a second name is refused when opened.
	_, err = acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperHardLinked)
	_, err = acquireUpperDisk("", second, 16)
	require.ErrorIs(t, err, ErrRootfsUpperHardLinked)
	require.FileExists(t, persistent, "a refused image is never removed")

	require.NoError(t, os.Remove(second))
	u2, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err, "a single link is accepted again")
	require.NoError(t, u2.release())
}

func TestCheckPersistentUpperConfigGuestInitCapability(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "guest-init-old")
	require.NoError(t, os.WriteFile(old, []byte("\x7fELF upstream guest-init without marker"), 0o755))
	current := filepath.Join(dir, "guest-init-fork")
	require.NoError(t, os.WriteFile(current, []byte("\x7fELF ... "+guestcap.PersistentUpper+" ..."), 0o755))

	err := checkPersistentUpperConfig("/srv/p/upper.ext4", nil, old)
	require.ErrorIs(t, err, ErrGuestInitUnsupported)
	assert.Contains(t, err.Error(), old, "the error names the guest-init that was found")

	err = checkPersistentUpperConfig("/srv/p/upper.ext4", nil, filepath.Join(dir, "missing"))
	require.ErrorIs(t, err, ErrGuestInitUnsupported)

	require.NoError(t, checkPersistentUpperConfig("/srv/p/upper.ext4", []string{"/usr/local/bin/sandburg-*"}, current))

	// Without a persistent upper guest-init is not inspected.
	require.NoError(t, checkPersistentUpperConfig("", nil, old))
}

func TestCheckPersistentUpperConfigProtectPatterns(t *testing.T) {
	current := filepath.Join(t.TempDir(), "guest-init")
	require.NoError(t, os.WriteFile(current, []byte(guestcap.PersistentUpper), 0o755))

	err := checkPersistentUpperConfig("", []string{"/etc/sudoers.d/agent"}, current)
	require.ErrorIs(t, err, ErrRootfsProtect, "protect without a persistent upper is refused")

	for _, ok := range []string{"/etc/sudoers.d/agent", "/usr/local/bin/sandburg-*", "/opt/x"} {
		assert.NoError(t, checkPersistentUpperConfig("/u.ext4", []string{ok}, current), ok)
	}
	for _, bad := range []string{"relative", "/a/../b", "/a//b", "/a/./b", "/a*/b", "/a/*", "/a/b*c", "/a\nb", "/"} {
		assert.ErrorIs(t, checkPersistentUpperConfig("/u.ext4", []string{bad}, current), ErrRootfsProtect, "%q", bad)
	}
}

func TestUpperDiskPersistentRefreshWritesProtectList(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")
	bootstrap := createTestExt4(t, 10)

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })
	u.protect = []string{"/usr/local/bin/sandburg-*", "/etc/sudoers.d/agent"}
	require.NoError(t, u.refreshRuntimeFiles(bootstrap, nil))

	assert.Equal(t, "/usr/local/bin/sandburg-*\n/etc/sudoers.d/agent\n", debugfsCat(t, bootstrap, bootstrapProtectGuestPath))
	out, err := debugfsStatOutput(persistent, "/upper")
	require.NoError(t, err)
	assert.Contains(t, out, "File not found", "the upper itself stays untouched")
}

// Virtualization.framework locks a writable disk image itself when it
// attaches it and refuses the attachment while another open file description
// holds a lock. matchlock therefore must neither lock nor keep the image open.
func TestUpperDiskPersistentLeavesImageUnlockedForHypervisor(t *testing.T) {
	requireE2fsprogs(t)
	persistent := filepath.Join(t.TempDir(), "upper.ext4")

	u, err := acquireUpperDisk("", persistent, 16)
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.release() })

	hv, err := os.OpenFile(persistent, os.O_RDWR, 0)
	require.NoError(t, err)
	defer hv.Close()
	require.NoError(t, syscall.Flock(int(hv.Fd()), syscall.LOCK_EX|syscall.LOCK_NB),
		"the image must be lockable by the hypervisor while matchlock holds the VM")

	lockPath := persistent + upperLockSuffix
	info, err := os.Lstat(lockPath)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	_, err = acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperInUse, "the sibling lock still keeps a second VM out")

	require.NoError(t, u.release())
	assert.FileExists(t, lockPath, "the lock file stays, so no waiter locks a removed inode")
}

func TestUpperDiskPersistentLockFileChecks(t *testing.T) {
	dir := t.TempDir()
	persistent := filepath.Join(dir, "upper.ext4")
	lockPath := persistent + upperLockSuffix
	elsewhere := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(elsewhere, []byte("not touched"), 0o600))

	require.NoError(t, os.Symlink(elsewhere, lockPath))
	_, err := acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperSymlink)
	require.NoError(t, os.Remove(lockPath))

	require.NoError(t, os.Link(elsewhere, lockPath))
	_, err = acquireUpperDisk("", persistent, 16)
	require.ErrorIs(t, err, ErrRootfsUpperHardLinked)
	require.NoError(t, os.Remove(lockPath))

	require.NoError(t, os.Mkdir(lockPath, 0o700))
	_, err = acquireUpperDisk("", persistent, 16)
	require.Error(t, err)
	require.NoError(t, os.Remove(lockPath))

	assert.NoFileExists(t, persistent, "no image is created when the lock is refused")
	got, err := os.ReadFile(elsewhere)
	require.NoError(t, err)
	assert.Equal(t, "not touched", string(got))
}
