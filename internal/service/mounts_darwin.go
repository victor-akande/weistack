//go:build darwin

package service

import (
	"fmt"
	"path"

	"golang.org/x/sys/unix"
)

func listMounts() ([]Mount, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat count: %w", err)
	}
	if n <= 0 {
		return nil, nil
	}
	buf := make([]unix.Statfs_t, n+4)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat: %w", err)
	}
	mounts := make([]Mount, 0, n)
	for _, st := range buf[:n] {
		mp := unix.ByteSliceToString(st.Mntonname[:])
		if mp == "" {
			continue
		}
		fsType := unix.ByteSliceToString(st.Fstypename[:])
		local := st.Flags&unix.MNT_LOCAL != 0 && !isNetworkFSType(fsType)
		mounts = append(mounts, Mount{
			MountPoint: path.Clean(mp),
			FSType:     fsType,
			Local:      local,
		})
	}
	return mounts, nil
}
