package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RealFSProvider serves a host directory (or a single host file) to the guest.
//
// It never follows a symlink on the host. Every operation opens the parent
// directory component by component with O_NOFOLLOW, starting at a descriptor
// of the mount's root taken once, and then works relative to that descriptor.
// A path that runs into a symlink fails with ELOOP; MountRouter resolves the
// link inside the guest's namespace and tries again. Without this, a link
// that was already in the mounted directory and points out of it (a venv's
// bin/python, a skill in a sibling project) gave the guest read and write
// access to its target with the operator's rights.
type RealFSProvider struct {
	root     string
	ownerUID *uint32
	ownerGID *uint32

	mu     sync.Mutex
	dir    *os.File // the root directory, or the parent of a single-file mount
	single string   // the file's name for a single-file mount, else ""
}

// NewRealFSProvider opens root right away, so a later rename or replacement of
// one of its parents cannot redirect the mount. root itself is the operator's
// word: symlinks in it are resolved here, once.
func NewRealFSProvider(root string) *RealFSProvider {
	p := &RealFSProvider{root: root}
	_, _, _ = p.base()
	return p
}

// WithOwner sets a fixed uid and gid reported for all files in this mount,
// overriding the actual host ownership. Returns the receiver for chaining.
func (p *RealFSProvider) WithOwner(uid, gid uint32) *RealFSProvider {
	p.ownerUID = &uid
	p.ownerGID = &gid
	return p
}

func applyOwnerPtrs(fi FileInfo, uid, gid *uint32) FileInfo {
	if uid == nil && gid == nil {
		return fi
	}
	u := fi.UID()
	g := fi.GID()
	if uid != nil {
		u = *uid
	}
	if gid != nil {
		g = *gid
	}
	return fi.WithOwner(u, g)
}

func (p *RealFSProvider) applyOwner(fi FileInfo) FileInfo {
	return applyOwnerPtrs(fi, p.ownerUID, p.ownerGID)
}

func (p *RealFSProvider) Readonly() bool { return false }

// base returns the root descriptor and, for a single-file mount, its name. A
// root that did not exist yet is looked up again on the next call.
func (p *RealFSProvider) base() (*os.File, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dir != nil {
		return p.dir, p.single, nil
	}
	real, err := filepath.EvalSymlinks(p.root)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return nil, "", err
	}
	single := ""
	if !info.IsDir() {
		single = filepath.Base(real)
		real = filepath.Dir(real)
	}
	dir, err := os.Open(real)
	if err != nil {
		return nil, "", err
	}
	p.dir, p.single = dir, single
	return dir, single, nil
}

func ignoreEINTR(fn func() error) error {
	for {
		if err := fn(); err != unix.EINTR {
			return err
		}
	}
}

func openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	fd := -1
	err := ignoreEINTR(func() (err error) {
		fd, err = unix.Openat(dirfd, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
		return err
	})
	return fd, err
}

// at runs fn with the descriptor of path's parent directory and path's last
// element ("." for the root itself). No symlink is followed on the way.
func (p *RealFSProvider) at(op, path string, fn func(dirfd int, name string) error) error {
	dir, single, err := p.base()
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(dir)
	wrap := func(err error) error {
		if err == nil {
			return nil
		}
		return &fs.PathError{Op: op, Path: path, Err: err}
	}

	rel := strings.TrimPrefix(filepath.Clean("/"+path), "/")
	if single != "" {
		if rel != "" {
			return wrap(syscall.ENOTDIR)
		}
		return wrap(fn(int(dir.Fd()), single))
	}
	if rel == "" {
		return wrap(fn(int(dir.Fd()), "."))
	}

	parts := strings.Split(rel, "/")
	cur := int(dir.Fd())
	for i, part := range parts[:len(parts)-1] {
		next, err := openat(cur, part, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if i > 0 {
			_ = unix.Close(cur)
		}
		if err != nil {
			return wrap(err)
		}
		cur = next
	}
	if len(parts) > 1 {
		defer unix.Close(cur)
	}
	return wrap(fn(cur, parts[len(parts)-1]))
}

func fileModeFromUnix(m uint32) os.FileMode {
	mode := os.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	case unix.S_IFBLK:
		mode |= os.ModeDevice
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	}
	if m&unix.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if m&unix.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// lstatAt describes dirfd/name itself, never what a symlink points to.
func (p *RealFSProvider) lstatAt(dirfd int, name, display string) (FileInfo, error) {
	var st unix.Stat_t
	err := ignoreEINTR(func() error {
		return unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	})
	if err != nil {
		return FileInfo{}, err
	}
	mode := fileModeFromUnix(uint32(st.Mode))
	sys := &syscall.Stat_t{Dev: st.Dev, Ino: st.Ino, Uid: st.Uid, Gid: st.Gid}
	return p.applyOwner(NewFileInfoWithSys(display, st.Size, mode, time.Unix(st.Mtim.Unix()), mode.IsDir(), sys)), nil
}

func (p *RealFSProvider) Stat(path string) (FileInfo, error) {
	var info FileInfo
	err := p.at("stat", path, func(dirfd int, name string) (err error) {
		info, err = p.lstatAt(dirfd, name, filepath.Base(path))
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return syscall.ELOOP
		}
		return err
	})
	if err != nil {
		return FileInfo{}, err
	}
	return info, nil
}

func (p *RealFSProvider) ReadDir(path string) ([]DirEntry, error) {
	var result []DirEntry
	err := p.at("readdir", path, func(dirfd int, name string) error {
		fd, err := openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		names, err := f.Readdirnames(-1)
		if err != nil {
			return err
		}
		result = make([]DirEntry, 0, len(names))
		for _, n := range names {
			info, err := p.lstatAt(fd, n, n)
			if err != nil {
				continue
			}
			result = append(result, NewDirEntry(n, info.IsDir(), info.Mode(), info))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (p *RealFSProvider) Open(path string, flags int, mode os.FileMode) (Handle, error) {
	var h Handle
	err := p.at("open", path, func(dirfd int, name string) error {
		fd, err := openat(dirfd, name, flags, uint32(mode.Perm()))
		if err != nil {
			return err
		}
		h = &realHandle{file: os.NewFile(uintptr(fd), filepath.Base(path)), ownerUID: p.ownerUID, ownerGID: p.ownerGID}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (p *RealFSProvider) Create(path string, mode os.FileMode) (Handle, error) {
	return p.Open(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, mode)
}

func (p *RealFSProvider) Mkdir(path string, mode os.FileMode) error {
	return p.at("mkdir", path, func(dirfd int, name string) error {
		return unix.Mkdirat(dirfd, name, uint32(mode.Perm()))
	})
}

func (p *RealFSProvider) Chmod(path string, mode os.FileMode) error {
	return p.at("chmod", path, func(dirfd int, name string) error {
		// Through a descriptor: fchmodat follows symlinks, and its NOFOLLOW
		// flag is not available everywhere. A file the operator cannot read
		// falls back to a checked fchmodat.
		fd, err := openat(dirfd, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			defer unix.Close(fd)
			return ignoreEINTR(func() error { return unix.Fchmod(fd, uint32(mode.Perm())) })
		}
		if err != unix.EACCES {
			return err
		}
		return unix.Fchmodat(dirfd, name, uint32(mode.Perm()), unix.AT_SYMLINK_NOFOLLOW)
	})
}

func (p *RealFSProvider) Remove(path string) error {
	return p.at("remove", path, func(dirfd int, name string) error {
		return removeAt(dirfd, name)
	})
}

// removeAt unlinks a file or symlink, or removes an empty directory.
func removeAt(dirfd int, name string) error {
	err := ignoreEINTR(func() error { return unix.Unlinkat(dirfd, name, 0) })
	if err == nil {
		return nil
	}
	err1 := ignoreEINTR(func() error { return unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR) })
	if err1 == nil {
		return nil
	}
	// As os.Remove: ENOTDIR from rmdir means the unlink error is the real one.
	if err1 != unix.ENOTDIR {
		err = err1
	}
	return err
}

func (p *RealFSProvider) RemoveAll(path string) error {
	return p.at("removeall", path, func(dirfd int, name string) error {
		return removeAllAt(dirfd, name)
	})
}

func removeAllAt(dirfd int, name string) error {
	err := removeAt(dirfd, name)
	if err == nil || err == unix.ENOENT {
		return nil
	}
	fd, openErr := openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if openErr != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	names, readErr := f.Readdirnames(-1)
	if readErr != nil {
		return readErr
	}
	for _, n := range names {
		if err := removeAllAt(fd, n); err != nil {
			return err
		}
	}
	return removeAt(dirfd, name)
}

func (p *RealFSProvider) Rename(oldPath, newPath string) error {
	return p.at("rename", oldPath, func(oldDir int, oldName string) error {
		return p.at("rename", newPath, func(newDir int, newName string) error {
			return ignoreEINTR(func() error { return unix.Renameat(oldDir, oldName, newDir, newName) })
		})
	})
}

func (p *RealFSProvider) Symlink(target, link string) error {
	return p.at("symlink", link, func(dirfd int, name string) error {
		return unix.Symlinkat(target, dirfd, name)
	})
}

func (p *RealFSProvider) Readlink(path string) (string, error) {
	var target string
	err := p.at("readlink", path, func(dirfd int, name string) error {
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err != nil {
			return err
		}
		target = string(buf[:n])
		return nil
	})
	return target, err
}

func (p *RealFSProvider) Fsync(path string) error {
	return p.at("fsync", path, func(dirfd int, name string) error {
		fd, err := openat(dirfd, name, unix.O_RDONLY, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		return f.Sync()
	})
}

type realHandle struct {
	file     *os.File
	ownerUID *uint32
	ownerGID *uint32
}

func (h *realHandle) Read(p []byte) (int, error)                { return h.file.Read(p) }
func (h *realHandle) ReadAt(p []byte, off int64) (int, error)   { return h.file.ReadAt(p, off) }
func (h *realHandle) Write(p []byte) (int, error)               { return h.file.Write(p) }
func (h *realHandle) WriteAt(p []byte, off int64) (int, error)  { return h.file.WriteAt(p, off) }
func (h *realHandle) Seek(off int64, whence int) (int64, error) { return h.file.Seek(off, whence) }
func (h *realHandle) Close() error                              { return h.file.Close() }
func (h *realHandle) Sync() error                               { return h.file.Sync() }
func (h *realHandle) Truncate(size int64) error                 { return h.file.Truncate(size) }

func (h *realHandle) Stat() (FileInfo, error) {
	info, err := h.file.Stat()
	if err != nil {
		return FileInfo{}, err
	}
	fi := NewFileInfoWithSys(info.Name(), info.Size(), info.Mode(), info.ModTime(), info.IsDir(), info.Sys())
	return applyOwnerPtrs(fi, h.ownerUID, h.ownerGID), nil
}
