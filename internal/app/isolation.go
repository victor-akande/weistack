package app

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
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
	// evalDataDir is evalSymlinks for a directory that may not exist yet.
	evalDataDir(path string) (string, error)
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

func (r realIsolationSource) evalDataDir(path string) (string, error) {
	return resolveDataDir(path)
}

// resolveDataDir resolves the symlinks in path. On a service's first start
// the data directory does not exist yet: its parent is resolved instead
// (#350). It is not created here, because the start still has to look for
// an interrupted restore, for which a missing directory means something. A
// symlink that leads nowhere is an error, not a missing directory.
func resolveDataDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if !errors.Is(err, fs.ErrNotExist) {
		return resolved, err
	}
	if _, lerr := os.Lstat(abs); !errors.Is(lerr, fs.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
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
	dataDir, err := src.evalDataDir(cfg.DataDir)
	if err != nil {
		return view, ""
	}
	if !isUnderDir(dataDir, stateDir) {
		return view, ""
	}
	view.SeparatedUser = true
	return view, dataDir
}

// isInstalledService reports whether this server is the installed service:
// it runs as the marker's user, on the TLS directory that the unit gives it.
// It does not look at the data directory. The service's user can put a
// symlink there, and an administrator may have moved the data that way.
func isInstalledService(cfg config.Config, src isolationSource) bool {
	if src == nil || src.goos() == "windows" {
		return false
	}
	marker, err := src.readMarker(service.MarkerPath)
	if err != nil || marker.UID == 0 || marker.StateDir == "" {
		return false
	}
	if uid := src.euid(); uid <= 0 || uint64(uid) != uint64(marker.UID) {
		return false
	}
	return filepath.Clean(tlsDir(cfg)) == filepath.Join(marker.StateDir, "tls")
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

// prepareDataDir is serve's step between verifying isolation and opening
// the store. It finishes an interrupted restore, creates a missing data
// directory, and refuses one that other users may write to. Then it checks
// the directory again: a missing one was verified before it existed, and
// the server must not report a separation that no longer holds.
func prepareDataDir(cfg config.Config, view server.IsolationView, src isolationSource, log *slog.Logger) (server.IsolationView, error) {
	if cfg.Persist {
		if err := reconcileDaemonRestore(cfg.DataDir, log); err != nil {
			return server.IsolationView{}, err
		}
		if view.SeparatedUser {
			if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
				return server.IsolationView{}, fmt.Errorf("creating the data directory: %w", err)
			}
		}
		if err := checkDataDir(cfg, log); err != nil {
			return server.IsolationView{}, err
		}
	}
	if view.SeparatedUser && !sameDataDir(cfg.DataDir, src) {
		log.Warn("the data directory changed while WeiStack was starting: not reporting a separated service", "data_dir", cfg.DataDir)
		view.SeparatedUser = false
	}
	return view, nil
}

// sameDataDir reports whether dir, which verifyIsolation resolved, is a
// directory that exists and still resolves to itself.
func sameDataDir(dir string, src isolationSource) bool {
	resolved, err := src.evalSymlinks(dir)
	if err != nil || resolved != dir {
		return false
	}
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir()
}
