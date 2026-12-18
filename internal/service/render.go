package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"text/template"
	"unicode"
)

var (
	systemdSocketTmpl = template.Must(template.New("weistack.socket").Parse(GeneratedHeader + `
[Unit]
Description=WeiStack loopback port
Documentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md

[Socket]
ListenStream=127.0.0.1:{{.Port}}
{{if .IPv6Loopback}}ListenStream=[::1]:{{.Port}}
BindIPv6Only=ipv6-only
{{end}}FileDescriptorName=loopback
Service=weistack.service
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
`))

	systemdLANSocketTmpl = template.Must(template.New("weistack-lan.socket").Parse(GeneratedHeader + `
[Unit]
Description=WeiStack LAN port (-lan)
Documentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md

[Socket]
ListenStream={{.LANPort}}
BindIPv6Only=both
FileDescriptorName=lan
Service=weistack.service
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
`))

	systemdServiceTmpl = template.Must(template.New("weistack.service").Parse(GeneratedHeader + `
[Unit]
Description=WeiStack, a local Huawei Cloud emulator
Documentation=https://github.com/victor-akande/weistack/blob/main/docs/service.md
Requires=weistack.socket{{if .LAN}} weistack-lan.socket{{end}}
After=weistack.socket{{if .LAN}} weistack-lan.socket{{end}} network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User={{.User}}
Group={{.User}}
ExecStart={{.Binary}} {{.ServerArgs}}
Sockets=weistack.socket{{if .LAN}} weistack-lan.socket{{end}}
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
`))

	launchdPlistTmpl = template.Must(template.New("com.weistack.weistack.plist").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
` + GeneratedXMLHeader + `
<plist version="1.0">
<dict>
  <key>Label</key><string>{{.Label}}</string>
  <key>UserName</key><string>{{.User}}</string>
  <key>GroupName</key><string>{{.User}}</string>
  <key>ProgramArguments</key><array>{{range .Args}}<string>{{.}}</string>{{end}}</array>
  <key>EnvironmentVariables</key><dict><key>WEISTACK_REQUIRE_LOOPBACK</key><string>1</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>{{.LogPath}}</string>
  <key>StandardErrorPath</key><string>{{.LogPath}}</string>
</dict>
</plist>
`))
)

// RenderSystemdSocket renders /etc/systemd/system/weistack.socket for the
// loopback port.
func RenderSystemdSocket(port int, ipv6Loopback bool) ([]byte, error) {
	if port <= 0 || port > 65535 {
		return nil, &Error{
			Kind: KindUsage,
			Err:  fmt.Errorf("invalid port %d", port),
		}
	}
	var buf bytes.Buffer
	data := struct {
		Port         int
		IPv6Loopback bool
	}{
		Port:         port,
		IPv6Loopback: ipv6Loopback,
	}
	if err := systemdSocketTmpl.Execute(&buf, data); err != nil {
		return nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("rendering weistack.socket: %w", err),
		}
	}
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
	data := struct {
		LANPort int
	}{
		LANPort: lanPort,
	}
	if err := systemdLANSocketTmpl.Execute(&buf, data); err != nil {
		return nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("rendering weistack-lan.socket: %w", err),
		}
	}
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

	var buf bytes.Buffer
	data := struct {
		User       string
		Binary     string
		ServerArgs string
		LAN        bool
	}{
		User:       m.User,
		Binary:     m.Binary,
		ServerArgs: strings.Join(args, " "),
		LAN:        m.LAN,
	}
	if err := systemdServiceTmpl.Execute(&buf, data); err != nil {
		return nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("rendering weistack.service: %w", err),
		}
	}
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

	var buf bytes.Buffer
	data := struct {
		Label   string
		User    string
		Args    []string
		LogPath string
	}{
		Label:   labelEsc,
		User:    userEsc,
		Args:    escapedArgs,
		LogPath: logPathEsc,
	}
	if err := launchdPlistTmpl.Execute(&buf, data); err != nil {
		return nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("rendering %s.plist: %w", DarwinLabel, err),
		}
	}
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
