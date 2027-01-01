package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"
)

// RenderSystemdSocket renders /etc/systemd/system/weistack.socket for the
// loopback port.
func RenderSystemdSocket(port int, ipv6Loopback bool) ([]byte, error) {
	return renderLoopbackSocket("WeiStack loopback port", "", "loopback", port, ipv6Loopback)
}

// RenderSystemdApprovalsSocket renders
// /etc/systemd/system/weistack-approvals.socket for the approval page, so
// that systemd holds its port while the server is down. Its start is never
// refused for failing too often: free the port, and the next try works.
func RenderSystemdApprovalsSocket(port int, ipv6Loopback bool) ([]byte, error) {
	return renderLoopbackSocket("WeiStack approval page", "StartLimitIntervalSec=0\n", "approvals", port, ipv6Loopback)
}

func renderLoopbackSocket(description, unit, name string, port int, ipv6Loopback bool) ([]byte, error) {
	if port <= 0 || port > 65535 {
		return nil, &Error{
			Kind: KindUsage,
			Err:  fmt.Errorf("invalid port %d", port),
		}
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s\n[Unit]\nDescription=%s\nDocumentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md\n%s\n[Socket]\nListenStream=127.0.0.1:%d\n", GeneratedHeader, description, unit, port)
	if ipv6Loopback {
		fmt.Fprintf(&buf, "ListenStream=[::1]:%d\nBindIPv6Only=ipv6-only\n", port)
	}
	fmt.Fprintf(&buf, "FileDescriptorName=%s\nService=weistack.service\nTriggerLimitIntervalSec=0\n\n[Install]\nWantedBy=sockets.target\n", name)
	return buf.Bytes(), nil
}

// RenderSystemdLANSocket renders /etc/systemd/system/weistack-lan.socket for
// the LAN HTTPS port.
func RenderSystemdLANSocket(lanPort int) ([]byte, error) {
	if lanPort <= 0 || lanPort > 65535 {
		return nil, &Error{
			Kind: KindUsage,
			Err:  fmt.Errorf("invalid LAN port %d", lanPort),
		}
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s\n[Unit]\nDescription=WeiStack LAN port (-lan)\nDocumentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md\n\n[Socket]\nListenStream=%d\nBindIPv6Only=both\nFileDescriptorName=lan\nService=weistack.service\nTriggerLimitIntervalSec=0\n\n[Install]\nWantedBy=sockets.target\n", GeneratedHeader, lanPort)
	return buf.Bytes(), nil
}

// RenderSystemdService renders /etc/systemd/system/weistack.service from m.
// It validates m.Binary, m.User, and every argument word against CheckWord
// before rendering so systemd quoting and specifier expansion never apply.
func RenderSystemdService(m Marker) ([]byte, error) {
	if m.Binary == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("binary path must not be empty")}
	}
	if m.User == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("service user must not be empty")}
	}
	if m.StateDir == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("state directory must not be empty")}
	}
	if err := CheckWord(m.Binary); err != nil {
		return nil, err
	}
	if err := CheckWord(m.User); err != nil {
		return nil, err
	}

	flagsCopy := append([]string(nil), m.ServerFlags...)
	sort.Strings(flagsCopy)
	args := ServerArgs(m.StateDir, flagsCopy)
	for _, arg := range args {
		if err := CheckWord(arg); err != nil {
			return nil, err
		}
	}

	lanSocket := ""
	if m.LAN {
		lanSocket = " weistack-lan.socket"
	}
	// Not in Requires=: when the port of the approval page is taken, nothing
	// can be approved, and everything else still works.
	page := ""
	if m.HasApprovalsSocket() {
		page = " weistack-approvals.socket"
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `%s
[Unit]
Description=WeiStack, a local Huawei Cloud emulator
Documentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md
Requires=weistack.socket%s
After=weistack.socket%s%s network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=%s
Group=%s
ExecStart=%s %s
Sockets=weistack.socket%s%s
Environment=WEISTACK_REQUIRE_SOCKETS=1
Restart=on-failure
RestartSec=2
StateDirectory=weistack
StateDirectoryMode=0700
UMask=0077
LimitCORE=0

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
`, GeneratedHeader, lanSocket, lanSocket, page, m.User, m.User, m.Binary, strings.Join(args, " "), lanSocket, page)
	return buf.Bytes(), nil
}

// RenderSystemdApprovalsDropIn renders
// /etc/systemd/system/weistack.service.d/approvals.conf for binary. It
// validates binary with CheckWord before rendering so systemd quoting and
// specifier expansion never apply.
func RenderSystemdApprovalsDropIn(binary string) ([]byte, error) {
	if binary == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("binary path must not be empty")}
	}
	if err := CheckWord(binary); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `# Generated by WeiStack. DO NOT EDIT
# Approval rules are in use on this machine. WeiStack v0.7 and older
# ignore them, so with such a version this check fails and the service
# does not start. To run an older version WITHOUT approvals, remove this
# file, then: systemctl daemon-reload
[Service]
ExecStartPre=%s approvals check
`, binary)
	return buf.Bytes(), nil
}

// RenderLaunchdPlist renders /Library/LaunchDaemons/com.weistack.weistack.plist
// from m. It validates m.Binary, m.User, and every element of m.ServerFlags
// with CheckWord, rejects control characters in m.StateDir and m.LogDir, and
// XML-escapes every <string> element with encoding/xml.EscapeText.
func RenderLaunchdPlist(m Marker) ([]byte, error) {
	if m.Binary == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("binary path must not be empty")}
	}
	if m.User == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("service user must not be empty")}
	}
	if m.StateDir == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("state directory must not be empty")}
	}
	if m.LogDir == "" {
		return nil, &Error{Kind: KindUsage, Err: errors.New("log directory must not be empty")}
	}
	if err := CheckWord(m.Binary); err != nil {
		return nil, err
	}
	if err := CheckWord(m.User); err != nil {
		return nil, err
	}
	if err := checkNoControl(m.StateDir); err != nil {
		return nil, err
	}
	if err := checkNoControl(m.LogDir); err != nil {
		return nil, err
	}

	flagsCopy := append([]string(nil), m.ServerFlags...)
	sort.Strings(flagsCopy)
	for _, f := range flagsCopy {
		if err := CheckWord(f); err != nil {
			return nil, err
		}
	}

	rawArgs := append([]string{m.Binary}, ServerArgs(m.StateDir, flagsCopy)...)
	escapedArgs := make([]string, len(rawArgs))
	for i, arg := range rawArgs {
		esc, err := xmlEscape(arg)
		if err != nil {
			return nil, err
		}
		escapedArgs[i] = esc
	}

	labelEsc, err := xmlEscape(DarwinLabel)
	if err != nil {
		return nil, err
	}
	userEsc, err := xmlEscape(m.User)
	if err != nil {
		return nil, err
	}
	logPathEsc, err := xmlEscape(path.Join(m.LogDir, "weistack.log"))
	if err != nil {
		return nil, err
	}

	var argsBuf strings.Builder
	for _, arg := range escapedArgs {
		argsBuf.WriteString("<string>")
		argsBuf.WriteString(arg)
		argsBuf.WriteString("</string>")
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
%s
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>UserName</key><string>%s</string>
  <key>GroupName</key><string>%s</string>
  <key>ProgramArguments</key><array>%s</array>
  <key>EnvironmentVariables</key><dict><key>WEISTACK_REQUIRE_LOOPBACK</key><string>1</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, GeneratedXMLHeader, labelEsc, userEsc, userEsc, argsBuf.String(), logPathEsc, logPathEsc)
	return buf.Bytes(), nil
}

// IsManagedUnit reports whether content starts with GeneratedHeader on its
// first line.
func IsManagedUnit(content []byte) bool {
	first, _, _ := bytes.Cut(content, []byte("\n"))
	return string(first) == GeneratedHeader
}

// IsManagedPlist reports whether content contains GeneratedXMLHeader.
func IsManagedPlist(content []byte) bool {
	return bytes.Contains(content, []byte(GeneratedXMLHeader))
}

func checkNoControl(s string) error {
	for _, r := range s {
		if unicode.IsControl(r) {
			return &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("value %q contains forbidden control character %q", s, r),
			}
		}
	}
	return nil
}

func xmlEscape(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("escaping XML text: %w", err),
		}
	}
	return buf.String(), nil
}
