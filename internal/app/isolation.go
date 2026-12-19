package app

import (
	"path/filepath"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
)

// isolationSource abstracts the OS and marker lookups needed to compute the
// server's start-up isolation view so tests need no root and no real marker.
type isolationSource interface {
	goos() string
	readMarker(path string) (service.Marker, error)
	euid() int
	evalSymlinks(path string) (string, error)
}

type realIsolationSource struct {
	sys *service.System
}

func newRealIsolationSource() isolationSource {
	return realIsolationSource{sys: service.RealSystem()}
}

func (r realIsolationSource) goos() string { return r.sys.GOOS }

func (r realIsolationSource) readMarker(path string) (service.Marker, error) {
	return r.sys.ReadMarker(path)
}

func (r realIsolationSource) euid() int { return r.sys.EUID() }

func (r realIsolationSource) evalSymlinks(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// computeIsolationView computes the server's self-reported isolation view once
// at start-up. On Windows, or whenever the marker, effective UID, or data
// directory cannot be verified, SeparatedUser is false.
func computeIsolationView(cfg config.Config, src isolationSource) server.IsolationView {
	view, _ := verifyIsolation(cfg, src)
	return view
}

// verifyIsolation is computeIsolationView, with the data directory it
// verified: symlinks resolved. When SeparatedUser is true, the server
// must open its store and files under that directory, not the path it
// was given, so a symlink changed after the check cannot move the live
// data outside the verified state directory (#262).
func verifyIsolation(cfg config.Config, src isolationSource) (server.IsolationView, string) {
	view := server.IsolationView{
		ServerView: server.IsolationViewForIAM(cfg.IAM),
	}
	if src == nil || src.goos() == "windows" {
		return view, ""
	}
	if cfg.DataDir == "" {
		return view, ""
	}
	marker, err := src.readMarker(service.MarkerPath)
	if err != nil {
		return view, ""
	}
	uid := src.euid()
	if uid <= 0 || marker.UID == 0 || uint64(uid) != uint64(marker.UID) {
		return view, ""
	}
	if marker.StateDir == "" {
		return view, ""
	}
	stateDir, err := src.evalSymlinks(marker.StateDir)
	if err != nil {
		return view, ""
	}
	dataDir, err := src.evalSymlinks(cfg.DataDir)
	if err != nil {
		return view, ""
	}
	if !isUnderDir(dataDir, stateDir) {
		return view, ""
	}
	view.SeparatedUser = true
	return view, dataDir
}

// isUnderDir reports whether dir is equal to or inside base. Both paths must
// be absolute.
func isUnderDir(dir, base string) bool {
	if dir == "" || base == "" || !filepath.IsAbs(dir) || !filepath.IsAbs(base) {
		return false
	}
	rel, err := filepath.Rel(base, dir)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// isolationBannerLine formats the single isolation line shown in the start-up
// banner. It never claims separation.
func isolationBannerLine(view server.IsolationView) string {
	if view.ServerView == server.IsolationChecked {
		return "isolation: Checked, unverified (run weistack doctor as each agent's OS user)"
	}
	return "isolation: Open (any request is accepted; see weistack doctor)"
}

// startupIsolation is serve's first step: isolation is verified before
// anything opens, and a separated server gets back a config whose data
// directory is the one verified, so every later open uses it (#262).
func startupIsolation(cfg config.Config, src isolationSource) (config.Config, server.IsolationView) {
	view, verified := verifyIsolation(cfg, src)
	if view.SeparatedUser {
		cfg.DataDir = verified
	}
	return cfg, view
}
