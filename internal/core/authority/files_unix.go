//go:build !windows

package authority

import (
	"errors"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// ownerAndModes: this system says who owns a file, and who may read it.
const ownerAndModes = true

// uint64Of widens a mode, or a device or inode number, whose type differs by system.
func uint64Of[T ~uint16 | ~int32 | ~uint32 | ~int64 | ~uint64](v T) uint64 {
	return uint64(v) //nolint:gosec // only ever compared for equality
}

func metaOf(st *unix.Stat_t) meta {
	sec, nsec := st.Mtim.Unix()
	csec, cnsec := st.Ctim.Unix()
	kind := uint64Of(st.Mode) & unix.S_IFMT
	return meta{
		id: identity{
			dev: uint64Of(st.Dev), ino: uint64Of(st.Ino), size: st.Size,
			mtime: [2]int64{sec, nsec}, ctime: [2]int64{csec, cnsec},
		},
		regular: kind == unix.S_IFREG,
		dir:     kind == unix.S_IFDIR,
		perm:    os.FileMode(uint64Of(st.Mode) & 0o777),
		uid:     int(st.Uid),
	}
}

func lstatFile(path string) (meta, error) {
	var st unix.Stat_t
	for {
		err := unix.Lstat(path, &st)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return meta{}, &os.PathError{Op: "lstat", Path: path, Err: err}
		}
		return metaOf(&st), nil
	}
}

func fstatFile(f *os.File) (meta, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return meta{}, &os.PathError{Op: "fstat", Path: f.Name(), Err: err}
	}
	return metaOf(&st), nil
}

// sameFile reports whether an open file is the one that lstat saw.
func sameFile(opened, seen meta) bool { return opened.id == seen.id }

// openFile follows no link, and does not wait on a pipe.
func openFile(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, fileMode) //nolint:gosec // the authority's own files
}

func renameFile(from, to string) error { return os.Rename(from, to) }

func removeFile(path string) error { return os.Remove(path) }

// syncDir makes created, renamed and removed entries of dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the authority's own directories
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func currentUID() int { return os.Geteuid() }

// userName is what chown calls this user.
func userName() string {
	id := strconv.Itoa(currentUID())
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}
