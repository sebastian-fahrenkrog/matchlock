package vfs

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// confineFixture is a project next to a directory that is not mounted, routed
// the way sandburg mounts it: the project writable, .git/hooks, a settings
// file and .claude/skills read-only over themselves, .sandburg.json hidden
// behind an empty file.
func confineFixture(t *testing.T) (*MountRouter, string, string) {
	t.Helper()
	base := t.TempDir()
	project := filepath.Join(base, "project")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{".git/hooks", ".claude/skills", "sub/deep", "skills/own"} {
		require.NoError(t, os.MkdirAll(filepath.Join(project, d), 0o755))
	}
	require.NoError(t, os.MkdirAll(outside, 0o755))
	write := func(path, text string) {
		require.NoError(t, os.WriteFile(path, []byte(text), 0o644))
	}
	write(filepath.Join(outside, "secret"), "SECRET")
	write(filepath.Join(project, ".claude/settings.json"), "original")
	write(filepath.Join(project, ".sandburg.json"), "limits")
	write(filepath.Join(project, "sub/file"), "inside")
	write(filepath.Join(project, "skills/own/SKILL.md"), "own skill")
	blind := filepath.Join(base, "blind")
	write(blind, "")

	ro := func(host string) Provider { return NewReadonlyProvider(NewRealFSProvider(host)) }
	return NewMountRouter(map[string]Provider{
		"/workspace":                       NewRealFSProvider(project),
		"/workspace/.git/hooks":            ro(filepath.Join(project, ".git/hooks")),
		"/workspace/.claude/settings.json": ro(filepath.Join(project, ".claude/settings.json")),
		"/workspace/.claude/skills":        ro(filepath.Join(project, ".claude/skills")),
		"/workspace/.sandburg.json":        ro(blind),
	}), project, outside
}

func routerRead(r *MountRouter, path string) (string, error) {
	h, err := r.Open(path, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer h.Close()
	b, err := io.ReadAll(h)
	return string(b), err
}

func routerWrite(r *MountRouter, path, text string) error {
	h, err := r.Open(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer h.Close()
	_, err = h.Write([]byte(text))
	return err
}

func hostText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func TestConfine_LinkOutOfTheMountIsRefused(t *testing.T) {
	r, project, outside := confineFixture(t)
	secret := filepath.Join(outside, "secret")
	require.NoError(t, os.Symlink(secret, filepath.Join(project, "abs")))
	require.NoError(t, os.Symlink("../outside/secret", filepath.Join(project, "rel")))
	require.NoError(t, os.Symlink("../outside", filepath.Join(project, "dir")))
	require.NoError(t, os.Symlink("dir", filepath.Join(project, "chain")))

	for _, p := range []string{"abs", "rel", "dir/secret", "chain/secret"} {
		guest := "/workspace/" + p
		_, err := r.Stat(guest)
		assert.ErrorIs(t, err, syscall.EACCES, "stat %s", p)
		_, err = routerRead(r, guest)
		assert.ErrorIs(t, err, syscall.EACCES, "read %s", p)
		assert.ErrorIs(t, routerWrite(r, guest, "evil"), syscall.EACCES, "write %s", p)
		assert.ErrorIs(t, r.Chmod(guest, 0o777), syscall.EACCES, "chmod %s", p)
	}
	_, err := r.ReadDir("/workspace/dir")
	assert.ErrorIs(t, err, syscall.EACCES)
	assert.ErrorIs(t, r.Mkdir("/workspace/dir/new", 0o755), syscall.EACCES)
	assert.ErrorIs(t, r.Remove("/workspace/dir/secret"), syscall.EACCES)
	assert.ErrorIs(t, r.Rename("/workspace/sub/file", "/workspace/dir/file"), syscall.EACCES)
	assert.ErrorIs(t, r.Rename("/workspace/dir/secret", "/workspace/loot"), syscall.EACCES)
	assert.Equal(t, "SECRET", hostText(t, secret))

	// The links themselves can still be moved and removed.
	require.NoError(t, r.Rename("/workspace/abs", "/workspace/sub/abs"))
	require.NoError(t, r.Remove("/workspace/sub/abs"))
	assert.Equal(t, "SECRET", hostText(t, secret))
}

// A relative link that is harmless where it is leads elsewhere once moved up.
func TestConfine_MovedRelativeLinkCannotEscape(t *testing.T) {
	r, project, _ := confineFixture(t)
	require.NoError(t, os.Symlink("../../outside", filepath.Join(project, "sub/deep/l")))
	require.NoError(t, r.Rename("/workspace/sub/deep/l", "/workspace/sub/l"))
	require.NoError(t, r.Rename("/workspace/sub/l", "/workspace/l"))
	_, err := routerRead(r, "/workspace/l/secret")
	assert.ErrorIs(t, err, syscall.EACCES)
}

func TestConfine_LinksInsideTheProjectKeepWorking(t *testing.T) {
	r, project, _ := confineFixture(t)
	require.NoError(t, os.Symlink("sub", filepath.Join(project, "in")))
	require.NoError(t, os.Symlink("../in/file", filepath.Join(project, "sub/again")))
	// Out of the nested .claude/skills mount, but still in the project.
	require.NoError(t, os.Symlink("../../skills/own", filepath.Join(project, ".claude/skills/own")))

	for path, want := range map[string]string{
		"/workspace/in/file":                     "inside",
		"/workspace/in/again":                    "inside",
		"/workspace/.claude/skills/own/SKILL.md": "own skill",
	} {
		got, err := routerRead(r, path)
		require.NoError(t, err, path)
		assert.Equal(t, want, got, path)
	}
	require.NoError(t, routerWrite(r, "/workspace/in/new", "x"))
	assert.Equal(t, "x", hostText(t, filepath.Join(project, "sub/new")))
	entries, err := r.ReadDir("/workspace/in")
	require.NoError(t, err)
	assert.NotEmpty(t, entries)
	require.NoError(t, r.Rename("/workspace/in/new", "/workspace/in/newer"))
}

func TestConfine_LinkLoop(t *testing.T) {
	r, project, _ := confineFixture(t)
	require.NoError(t, os.Symlink("b", filepath.Join(project, "a")))
	require.NoError(t, os.Symlink("a", filepath.Join(project, "b")))
	_, err := r.Stat("/workspace/a")
	assert.Error(t, err)
}

// A link that leads into a read-only mount ends in that mount, not in the
// writable project underneath it.
func TestConfine_LinkIntoReadonlyMount(t *testing.T) {
	r, project, _ := confineFixture(t)
	require.NoError(t, os.Symlink(".git", filepath.Join(project, "g")))
	require.NoError(t, os.Symlink("..", filepath.Join(project, "sub/up")))
	assert.ErrorIs(t, routerWrite(r, "/workspace/g/hooks/pre-commit", "evil"), syscall.EROFS)
	assert.ErrorIs(t, routerWrite(r, "/workspace/sub/up/.claude/settings.json", "evil"), syscall.EROFS)
	got, err := routerRead(r, "/workspace/sub/up/.sandburg.json")
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.ErrorIs(t, r.Rename("/workspace/sub/up/.git", "/workspace/moved"), syscall.EBUSY)
}

func TestConfine_OtherSpellingsHitTheSameMount(t *testing.T) {
	old := foldNames
	foldNames = true
	defer func() { foldNames = old }()
	r, project, _ := confineFixture(t)

	for _, p := range []string{".Sandburg.json", ".SANDBURG.JSON", ".\u017fandburg.json"} {
		got, err := routerRead(r, "/workspace/"+p)
		require.NoError(t, err, p)
		assert.Empty(t, got, "%s must show the hidden file", p)
	}
	for _, p := range []string{
		".Sandburg.json", ".\u017fandburg.json", ".Claude/Settings.JSON",
		".claude/\u017fettings.json", ".GIT/hooks/pre-commit", ".git/HOO\u212aS/pre-commit",
	} {
		assert.ErrorIs(t, routerWrite(r, "/workspace/"+p, "evil"), syscall.EROFS, p)
	}
	assert.ErrorIs(t, r.Rename("/workspace/.GIT", "/workspace/x"), syscall.EBUSY)
	assert.Equal(t, "limits", hostText(t, filepath.Join(project, ".sandburg.json")))
	assert.Equal(t, "original", hostText(t, filepath.Join(project, ".claude/settings.json")))
}

func TestConfine_ParentOfAMountStaysInPlace(t *testing.T) {
	r, project, _ := confineFixture(t)
	assert.ErrorIs(t, r.Rename("/workspace/.git", "/workspace/.git2"), syscall.EBUSY)
	assert.ErrorIs(t, r.Rename("/workspace/.claude", "/workspace/c"), syscall.EBUSY)
	assert.ErrorIs(t, r.Rename("/workspace/sub", "/workspace/.git"), syscall.EBUSY)
	assert.ErrorIs(t, r.Remove("/workspace/.git"), syscall.EBUSY)
	assert.ErrorIs(t, r.RemoveAll("/workspace/.claude"), syscall.EBUSY)
	assert.DirExists(t, filepath.Join(project, ".git/hooks"))
	require.NoError(t, r.Rename("/workspace/sub/deep", "/workspace/deep"))
}

// The mount holds on to the directory it was given.
func TestConfine_RootIsPinnedAtStart(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	other := filepath.Join(base, "other")
	require.NoError(t, os.Mkdir(root, 0o755))
	require.NoError(t, os.Mkdir(other, 0o755))
	p := NewRealFSProvider(root)
	require.NoError(t, os.Rename(root, root+".old"))
	require.NoError(t, os.Symlink(other, root))
	h, err := p.Create("/f", 0o644)
	require.NoError(t, err)
	require.NoError(t, h.Close())
	assert.NoFileExists(t, filepath.Join(other, "f"))
}

func TestConfine_RemoveAllDoesNotFollowLinks(t *testing.T) {
	r, project, outside := confineFixture(t)
	require.NoError(t, os.Symlink(outside, filepath.Join(project, "sub/deep/l")))
	require.NoError(t, r.RemoveAll("/workspace/sub"))
	assert.NoDirExists(t, filepath.Join(project, "sub"))
	assert.FileExists(t, filepath.Join(outside, "secret"))
}

// The guest swaps a directory for a link to the outside while the host is
// resolving the same path: at no moment may an operation land outside.
func TestConfine_SwapRace(t *testing.T) {
	r, project, outside := confineFixture(t)
	real := filepath.Join(project, "real")
	require.NoError(t, os.Mkdir(real, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(real, "secret"), []byte("inside"), 0o644))
	link := filepath.Join(project, "link")
	require.NoError(t, os.Symlink(outside, link))

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		p, tmp := filepath.Join(project, "p"), filepath.Join(project, "tmp")
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, from := range []string{real, link} {
				_ = os.Rename(from, p)
				_ = os.Rename(p, tmp)
				_ = os.Rename(tmp, from)
			}
		}
	}()
	hits := 0
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if got, err := routerRead(r, "/workspace/p/secret"); err == nil {
			hits++
			require.Equal(t, "inside", got)
		}
		_ = routerWrite(r, "/workspace/p/new", "x")
	}
	close(stop)
	<-done
	assert.Positive(t, hits, "the race never opened the real directory")
	assert.NoFileExists(t, filepath.Join(outside, "new"))
}
