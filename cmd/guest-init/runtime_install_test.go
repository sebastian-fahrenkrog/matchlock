//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readBeneath(t *testing.T, root, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, path))
	require.NoError(t, err)
	return string(data)
}

func TestParseBootConfigOverlayPersistent(t *testing.T) {
	cmdline := filepath.Join(t.TempDir(), "cmdline")
	require.NoError(t, os.WriteFile(cmdline, []byte("matchlock.dns=1.1.1.1 matchlock.overlay.lower=vdb matchlock.overlay.upper=vdc matchlock.overlay.persistent=1"), 0o644))
	cfg, err := parseBootConfig(cmdline)
	require.NoError(t, err)
	assert.True(t, cfg.Overlay.Enabled)
	assert.True(t, cfg.Overlay.Persistent)

	require.NoError(t, os.WriteFile(cmdline, []byte("matchlock.dns=1.1.1.1 matchlock.overlay.lower=vdb matchlock.overlay.upper=vdc"), 0o644))
	cfg, err = parseBootConfig(cmdline)
	require.NoError(t, err)
	assert.False(t, cfg.Overlay.Persistent)
}

func TestReadRuntimePayload(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "init")
	require.NoError(t, os.WriteFile(self, []byte("bin"), 0o755))
	ca := filepath.Join(dir, "ca.crt")

	p, err := readRuntimePayload(self, ca)
	require.NoError(t, err)
	assert.Equal(t, []byte("bin"), p.GuestInit)
	assert.Nil(t, p.CACert, "no CA file means no interception")

	require.NoError(t, os.WriteFile(ca, []byte("pem"), 0o644))
	p, err = readRuntimePayload(self, ca)
	require.NoError(t, err)
	assert.Equal(t, []byte("pem"), p.CACert)
}

func TestInstallRuntimePayloadFreshTree(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, installRuntimePayload(root, &runtimePayload{GuestInit: []byte("init-v2"), CACert: []byte("ca-2")}))

	for _, p := range []string{guestInitPath, guestAgentPath, guestFusedPath} {
		assert.Equal(t, "init-v2", readBeneath(t, root, p), p)
		info, err := os.Stat(filepath.Join(root, p))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), p)
	}
	assert.Equal(t, "ca-2", readBeneath(t, root, guestCACertPath))
}

func TestInstallRuntimePayloadReplacesWhatTheGuestLeft(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o644))

	// /opt/matchlock is a symlink to a directory outside the root.
	require.NoError(t, os.MkdirAll(filepath.Join(root, "opt"), 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "opt", "matchlock")))
	// /etc/ssl is a file, the CA a symlink to the victim.
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "ssl"), []byte("x"), 0o644))

	require.NoError(t, installRuntimePayload(root, &runtimePayload{GuestInit: []byte("fresh"), CACert: []byte("ca")}))

	info, err := os.Lstat(filepath.Join(root, "opt", "matchlock"))
	require.NoError(t, err)
	assert.True(t, info.IsDir(), "symlinked directory must be replaced by a real one")
	assert.Equal(t, "fresh", readBeneath(t, root, guestAgentPath))
	assert.Equal(t, "ca", readBeneath(t, root, guestCACertPath))

	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "nothing may be written through the symlink")
	got, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(got))
}

func TestInstallRuntimePayloadReplacesSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o644))

	dir := filepath.Join(root, "opt", "matchlock")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Symlink(victim, filepath.Join(dir, "guest-agent")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "guest-fused"), []byte("guest-modified"), 0o777))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "guest-init"), 0o755))

	require.NoError(t, installRuntimePayload(root, &runtimePayload{GuestInit: []byte("fresh")}))

	for _, p := range []string{guestInitPath, guestAgentPath, guestFusedPath} {
		info, err := os.Lstat(filepath.Join(root, p))
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular(), p)
		assert.Equal(t, "fresh", readBeneath(t, root, p), p)
	}
	got, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(got))
}

func TestInstallRuntimePayloadFailsOnNonEmptyDirectoryTarget(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "opt", "matchlock", "guest-agent", "x"), 0o755))

	err := installRuntimePayload(root, &runtimePayload{GuestInit: []byte("fresh")})
	require.ErrorIs(t, err, ErrRuntimeInstall)
}

func TestInstallRuntimePayloadWithoutCARemovesStaleOne(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, installRuntimePayload(root, &runtimePayload{GuestInit: []byte("a"), CACert: []byte("old-ca")}))
	require.NoError(t, installRuntimePayload(root, &runtimePayload{GuestInit: []byte("a")}))
	assert.NoFileExists(t, filepath.Join(root, guestCACertPath))

	// Missing parents are fine, and a symlinked parent is not followed.
	root2 := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "matchlock-ca.crt")
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(root2, "etc", "ssl"), 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(root2, "etc", "ssl", "certs")))
	require.NoError(t, installRuntimePayload(root2, &runtimePayload{GuestInit: []byte("a")}))
	assert.FileExists(t, victim)
}
