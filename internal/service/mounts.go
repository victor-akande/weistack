package service

import (
	"bufio"
	"bytes"
	"path"
	"strconv"
	"strings"
)

// Mount describes a mounted filesystem inspected during a purge scan.
type Mount struct {
	MountPoint string
	FSType     string
	Local      bool
}

var skippedPseudoFS = map[string]bool{
	"proc":            true,
	"sysfs":           true,
	"devtmpfs":        true,
	"devpts":          true,
	"devfs":           true,
	"cgroup":          true,
	"cgroup2":         true,
	"pstore":          true,
	"securityfs":      true,
	"debugfs":         true,
	"tracefs":         true,
	"configfs":        true,
	"fusectl":         true,
	"mqueue":          true,
	"hugetlbfs":       true,
	"autofs":          true,
	"binfmt_misc":     true,
	"efivarfs":        true,
	"bpf":             true,
	"nsfs":            true,
	"rpc_pipefs":      true,
	"selinuxfs":       true,
	"sockfs":          true,
	"pipefs":          true,
	"anon_inodefs":    true,
	"fdesc":           true,
	"volfs":           true,
	"fuse.gvfsd-fuse": true,
	"fuse.portal":     true,
}

var networkFSTypes = map[string]bool{
	"nfs":            true,
	"nfs4":           true,
	"cifs":           true,
	"smb":            true,
	"smb3":           true,
	"smbfs":          true,
	"afpfs":          true,
	"sshfs":          true,
	"fuse.sshfs":     true,
	"afs":            true,
	"ceph":           true,
	"glusterfs":      true,
	"fuse.glusterfs": true,
	"davfs":          true,
	"fuse.davfs":     true,
	"webdav":         true,
	"ncpfs":          true,
	"lustre":         true,
	"coda":           true,
	"9p":             true,
	"fuse.rclone":    true,
}

// isSkippedMount reports whether m is a virtual or runtime filesystem that the
// purge scan intentionally ignores without marking it unscanned.
func isSkippedMount(m Mount) bool {
	fsType := strings.ToLower(strings.TrimSpace(m.FSType))
	if skippedPseudoFS[fsType] {
		return true
	}
	mp := path.Clean(m.MountPoint)
	if fsType == "tmpfs" && (mp == "/run" || strings.HasPrefix(mp, "/run/")) {
		return true
	}
	return false
}

// isNetworkFSType reports whether fsType is a known network filesystem.
func isNetworkFSType(fsType string) bool {
	return networkFSTypes[strings.ToLower(strings.TrimSpace(fsType))]
}

// parseMountinfo parses Linux /proc/self/mountinfo content into Mount records.
func parseMountinfo(data []byte) []Mount {
	var mounts []Mount
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 5 || sep+1 >= len(fields) {
			continue
		}
		mp := unescapeMountinfoPath(fields[4])
		fsType := fields[sep+1]
		mounts = append(mounts, Mount{
			MountPoint: path.Clean(mp),
			FSType:     fsType,
			Local:      !isNetworkFSType(fsType),
		})
	}
	return mounts
}

// unescapeMountinfoPath decodes octal escapes (\040, \011, \012, \134) used in
// /proc/self/mountinfo mount point fields.
func unescapeMountinfoPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
