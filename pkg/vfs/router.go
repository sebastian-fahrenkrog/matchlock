package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type MountRouter struct {
	mounts []mount
}

type mount struct {
	path     string
	parts    []string // path's elements, folded (see foldName)
	provider Provider
}

func newMount(path string, provider Provider) mount {
	path = filepath.Clean(path)
	return mount{path: path, parts: foldedParts(path), provider: provider}
}

// maxLinks bounds how many symlinks one operation resolves.
const maxLinks = 40

func splitPath(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func foldedParts(path string) []string {
	parts := splitPath(path)
	for i, part := range parts {
		parts[i] = foldName(part)
	}
	return parts
}

// foldName maps every spelling the host's file system treats as the same name
// to one form. macOS volumes ignore case and normalization: ".Sandburg.json"
// opens ".sandburg.json", and so does ".\u017fandburg.json". Comparing mount
// points byte for byte let such a spelling slip past a deeper read-only mount
// and reach the host file underneath it. Linux file systems keep the names
// apart, so there they stay apart here as well.
func foldName(name string) string {
	if !foldNames {
		return name
	}
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(name)
	}
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(name)))
}

// foldNames is a variable so tests can cover both behaviours on any host.
var foldNames = runtime.GOOS == "darwin"

func hasPrefixParts(parts, prefix []string) bool {
	return len(parts) >= len(prefix) && slices.Equal(parts[:len(prefix)], prefix)
}

func NewMountRouter(mounts map[string]Provider) *MountRouter {
	r := &MountRouter{}
	for path, provider := range mounts {
		r.mounts = append(r.mounts, newMount(path, provider))
	}
	sort.Slice(r.mounts, func(i, j int) bool {
		return len(r.mounts[i].path) > len(r.mounts[j].path)
	})
	return r
}

func (r *MountRouter) Readonly() bool { return false }

// match finds the deepest mount path lies in and path's elements below it.
func (r *MountRouter) match(path string) (*mount, []string, bool) {
	raw := splitPath(filepath.Clean(path))
	folded := make([]string, len(raw))
	for i, part := range raw {
		folded[i] = foldName(part)
	}
	var best *mount
	for i := range r.mounts {
		m := &r.mounts[i]
		if (best == nil || len(m.parts) > len(best.parts)) && hasPrefixParts(folded, m.parts) {
			best = m
		}
	}
	if best == nil {
		return nil, nil, false
	}
	return best, raw[len(best.parts):], true
}

func (r *MountRouter) resolve(path string) (Provider, string, error) {
	m, rest, ok := r.match(path)
	if !ok {
		return nil, "", syscall.ENOENT
	}
	return m.provider, "/" + strings.Join(rest, "/"), nil
}

// expandLink replaces the first symlink in path by its target, read as the
// guest would read it: relative to the link's directory in the guest's own
// namespace. The result is routed again from the start, so a link that leads
// into a read-only mount ends in that mount, and one that leads out of every
// mount -- or is absolute, which means a host path -- is refused.
func (r *MountRouter) expandLink(path string, followLast bool) (string, bool, error) {
	m, rest, ok := r.match(path)
	if !ok {
		return "", false, syscall.ENOENT
	}
	for i := range rest {
		if i == len(rest)-1 && !followLast {
			break
		}
		target, err := m.provider.Readlink("/" + strings.Join(rest[:i+1], "/"))
		if err != nil {
			if errors.Is(err, syscall.EINVAL) {
				continue // exists, not a link
			}
			break
		}
		if filepath.IsAbs(target) {
			return "", false, syscall.EACCES
		}
		next := filepath.Join(append([]string{m.path}, rest[:i]...)...)
		next = filepath.Join(next, target)
		next = filepath.Join(append([]string{next}, rest[i+1:]...)...)
		if _, _, ok := r.match(next); !ok {
			return "", false, syscall.EACCES
		}
		return next, true, nil
	}
	return "", false, nil
}

// hitLink reports whether a provider may have stopped at a symlink: ELOOP, or
// ENOTDIR where the kernel says so for a link opened as a directory (Linux).
func hitLink(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR)
}

// follow runs fn on the provider for path. Providers never follow a symlink
// themselves; when one stops at a link, the link is expanded here and fn runs
// again on the new path, until it succeeds without meeting any.
func (r *MountRouter) follow(path string, followLast bool, fn func(p Provider, rel, path string) error) error {
	path = filepath.Clean(path)
	for i := 0; i < maxLinks; i++ {
		p, rel, err := r.resolve(path)
		if err != nil {
			return err
		}
		err = fn(p, rel, path)
		if !hitLink(err) {
			return err
		}
		next, changed, linkErr := r.expandLink(path, followLast)
		if linkErr != nil {
			return linkErr
		}
		if !changed {
			if errors.Is(err, syscall.ELOOP) {
				return syscall.EACCES
			}
			return err
		}
		path = next
	}
	return syscall.EACCES
}

// pinned reports whether path is a mount point or has one below it. Such a
// directory must not be renamed, replaced or removed: a mount is matched by
// name, so ".git" moved aside to ".git2" took the read-only .git/hooks with it
// to a name where it was writable.
func (r *MountRouter) pinned(path string) bool {
	parts := foldedParts(filepath.Clean(path))
	for i := range r.mounts {
		if hasPrefixParts(r.mounts[i].parts, parts) {
			return true
		}
	}
	return false
}

func (r *MountRouter) Stat(path string) (FileInfo, error) {
	path = filepath.Clean(path)
	var info FileInfo
	err := r.follow(path, true, func(p Provider, rel, _ string) (err error) {
		info, err = p.Stat(rel)
		return err
	})
	if err == nil {
		return info, nil
	}
	if !isMissingPathError(err) || !r.hasDescendantMount(path) {
		return FileInfo{}, err
	}
	return syntheticDirInfo(filepath.Base(path)), nil
}

func (r *MountRouter) ReadDir(path string) ([]DirEntry, error) {
	path = filepath.Clean(path)
	var entries []DirEntry
	readErr := r.follow(path, true, func(p Provider, rel, real string) (err error) {
		entries, err = p.ReadDir(rel)
		if err == nil {
			path = real
		}
		return err
	})
	if readErr != nil {
		if !isMissingPathError(readErr) {
			return nil, readErr
		}
		entries = nil
	}

	mountEntries := r.descendantMountEntries(path)
	if readErr != nil && len(mountEntries) == 0 {
		return nil, readErr
	}

	// Merge mountpoint entries so nested mounts are visible in directory
	// listings even when intermediate directories don't exist in the base
	// provider (for example /workspace/.host/example).
	byName := make(map[string]DirEntry, len(entries)+len(mountEntries))
	baseNames := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries)+len(mountEntries))
	for _, e := range entries {
		name := e.Name()
		byName[name] = e
		if !seen[name] {
			baseNames = append(baseNames, name)
			seen[name] = true
		}
	}

	var mountOnlyNames []string
	for name, entry := range mountEntries {
		byName[name] = entry
		if !seen[name] {
			mountOnlyNames = append(mountOnlyNames, name)
			seen[name] = true
		}
	}

	sort.Strings(mountOnlyNames)
	names := append(baseNames, mountOnlyNames...)

	merged := make([]DirEntry, 0, len(names))
	for _, name := range names {
		merged = append(merged, byName[name])
	}
	return merged, nil
}

func (r *MountRouter) descendantMountEntries(path string) map[string]DirEntry {
	entries := make(map[string]DirEntry)
	for _, m := range r.mounts {
		rel, ok := relativeDescendantPath(m.path, path)
		if !ok {
			continue
		}

		name := rel
		hasNested := false
		if idx := strings.Index(rel, "/"); idx >= 0 {
			name = rel[:idx]
			hasNested = true
		}
		if name == "" {
			continue
		}

		if hasNested {
			entries[name] = syntheticDirEntry(name)
			continue
		}

		if existing, ok := entries[name]; ok && existing.IsDir() {
			continue
		}

		info, err := m.provider.Stat("/")
		if err != nil {
			entries[name] = syntheticDirEntry(name)
			continue
		}
		entryInfo := NewFileInfo(name, info.Size(), info.Mode(), info.ModTime(), info.IsDir())
		entries[name] = NewDirEntry(name, info.IsDir(), info.Mode(), entryInfo)
	}
	return entries
}

func (r *MountRouter) hasDescendantMount(path string) bool {
	for _, m := range r.mounts {
		if _, ok := relativeDescendantPath(m.path, path); ok {
			return true
		}
	}
	return false
}

// relativeDescendantPath returns path relative to parent, spelled as in path,
// when path lies strictly below it.
func relativeDescendantPath(path, parent string) (string, bool) {
	parts := splitPath(filepath.Clean(path))
	parentParts := foldedParts(filepath.Clean(parent))
	if len(parts) <= len(parentParts) || !hasPrefixParts(foldedParts(filepath.Clean(path)), parentParts) {
		return "", false
	}
	return strings.Join(parts[len(parentParts):], "/"), true
}

func isMissingPathError(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR)
}

func syntheticDirEntry(name string) DirEntry {
	info := syntheticDirInfo(name)
	return NewDirEntry(name, true, info.Mode(), info)
}

func syntheticDirInfo(name string) FileInfo {
	return NewFileInfo(name, 0, os.ModeDir|0755, time.Now(), true)
}

func (r *MountRouter) Open(path string, flags int, mode os.FileMode) (Handle, error) {
	var h Handle
	err := r.follow(path, true, func(p Provider, rel, _ string) (err error) {
		h, err = p.Open(rel, flags, mode)
		return err
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (r *MountRouter) Create(path string, mode os.FileMode) (Handle, error) {
	var h Handle
	err := r.follow(path, true, func(p Provider, rel, _ string) (err error) {
		h, err = p.Create(rel, mode)
		return err
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (r *MountRouter) Mkdir(path string, mode os.FileMode) error {
	return r.follow(path, false, func(p Provider, rel, _ string) error {
		return p.Mkdir(rel, mode)
	})
}

func (r *MountRouter) Chmod(path string, mode os.FileMode) error {
	return r.follow(path, true, func(p Provider, rel, _ string) error {
		return p.Chmod(rel, mode)
	})
}

func (r *MountRouter) Remove(path string) error {
	return r.follow(path, false, func(p Provider, rel, path string) error {
		if r.pinned(path) {
			return syscall.EBUSY
		}
		return p.Remove(rel)
	})
}

func (r *MountRouter) RemoveAll(path string) error {
	return r.follow(path, false, func(p Provider, rel, path string) error {
		if r.pinned(path) {
			return syscall.EBUSY
		}
		return p.RemoveAll(rel)
	})
}

func (r *MountRouter) Rename(oldPath, newPath string) error {
	// Both paths can run into a symlink on the way; the inner follow handles
	// the new path, and what it cannot resolve is tried on the old one.
	return r.follow(oldPath, false, func(oldP Provider, oldRel, oldPath string) error {
		if _, err := oldP.Readlink(oldRel); hitLink(err) {
			return err // a link on the way to oldPath: expand that first
		}
		return r.follow(newPath, false, func(newP Provider, newRel, newPath string) error {
			if r.pinned(oldPath) || r.pinned(newPath) {
				return syscall.EBUSY
			}
			if oldP != newP {
				return syscall.EXDEV
			}
			return oldP.Rename(oldRel, newRel)
		})
	})
}

func (r *MountRouter) Symlink(target, link string) error {
	return r.follow(link, false, func(p Provider, rel, _ string) error {
		return p.Symlink(target, rel)
	})
}

func (r *MountRouter) Readlink(path string) (string, error) {
	var target string
	err := r.follow(path, false, func(p Provider, rel, _ string) (err error) {
		target, err = p.Readlink(rel)
		return err
	})
	return target, err
}

func (r *MountRouter) Fsync(path string) error {
	return r.follow(path, true, func(p Provider, rel, _ string) error {
		return p.Fsync(rel)
	})
}

func (r *MountRouter) AddMount(path string, provider Provider) {
	r.mounts = append(r.mounts, newMount(path, provider))
	sort.Slice(r.mounts, func(i, j int) bool {
		return len(r.mounts[i].path) > len(r.mounts[j].path)
	})
}

func (r *MountRouter) RemoveMount(path string) {
	path = filepath.Clean(path)
	for i, m := range r.mounts {
		if m.path == path {
			r.mounts = append(r.mounts[:i], r.mounts[i+1:]...)
			return
		}
	}
}
