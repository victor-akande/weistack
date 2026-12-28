package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/backup"
	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
)

type backupOutput struct {
	File    string `json:"file"`
	DataDir string `json:"data_dir"`
	From    string `json:"from"`
	// MissingCount is how many stored items the archive has no data of
	// (-allow-missing), and Missing names them, as many as its manifest does.
	MissingCount int      `json:"missing_count,omitempty"`
	Missing      []string `json:"missing,omitempty"`
}

type restoreOutput struct {
	DataDir  string `json:"data_dir"`
	MadeBy   string `json:"made_by"`
	MadeAt   string `json:"made_at"`
	VaultKey bool   `json:"vault_key"`
	// AuditLastSeq is the newest audit event the archive's manifest
	// names; 0 for archives made before v0.5.
	AuditLastSeq uint64 `json:"audit_last_seq"`
}

func extractOutFlag(args []string) (outFile string, rest []string, err error) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if a == "-out" || a == "--out" {
			if i+1 >= len(args) {
				return "", nil, errors.New("flag needs an argument: -out")
			}
			i++
			outFile = args[i]
			continue
		}
		if v, ok := strings.CutPrefix(a, "-out="); ok {
			outFile = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "--out="); ok {
			outFile = v
			continue
		}
		rest = append(rest, a)
	}
	return outFile, rest, nil
}

// extractAllowMissing takes -allow-missing out of a backup's arguments.
func extractAllowMissing(args []string) (allow bool, rest []string, err error) {
	rest = make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return allow, append(rest, args[i:]...), nil
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		switch {
		case !strings.HasPrefix(a, "-") || name != "allow-missing":
			rest = append(rest, a)
		case !hasValue:
			allow = true
		default:
			if allow, err = strconv.ParseBool(value); err != nil {
				return false, nil, fmt.Errorf("invalid value %q for -allow-missing", value)
			}
		}
	}
	return allow, rest, nil
}

// backupCommand archives the data directory: weistack backup [FILE | -out FILE]
// [-allow-missing] [flags], FILE "-" for stdout. A data directory no WeiStack has open is
// read directly; one in use is archived by the WeiStack running on it,
// through its admin API.
func backupCommand(ctx context.Context, env Env) error {
	outFile, rawArgs, err := extractOutFlag(env.Args[1:])
	if err != nil {
		return usageError(err)
	}
	allowMissing, rawArgs, err := extractAllowMissing(rawArgs)
	if err != nil {
		return usageError(err)
	}
	cfg, rest, help, err := loadConfigArgs(rawArgs, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 1 {
		return usageError(fmt.Errorf("usage: weistack backup [FILE] [-out FILE] [-allow-missing] [flags]; unexpected argument %q", rest[1]))
	}
	var file string
	if len(rest) == 1 {
		file = rest[0]
	}
	if outFile != "" && file != "" {
		return usageError(errors.New("backup: give either FILE or -out FILE, not both"))
	}
	if file == "-" && cfg.Output == config.OutputJSON {
		return usageError(errors.New("backup: cannot write archive to stdout (-) with -output json"))
	}
	if file == "-" && serviceIsTerminal(env.Stdout) {
		return usageError(errors.New("backup: refusing to write archive to a terminal; redirect stdout or use -out FILE"))
	}
	if outFile == "" && file == "" {
		file = "weistack-backup-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz"
	}
	db := filepath.Join(cfg.DataDir, databaseFile)
	if _, err := os.Stat(db); err != nil {
		return dataError(fmt.Errorf("backup: no WeiStack data in %s (-data-dir): %w", cfg.DataDir, err))
	}

	from := "directory"
	var made backup.Manifest
	write := func(w io.Writer) error {
		snapshot := func(fn func(store.Snapshot) error) error { return store.SnapshotFile(db, fn) }
		lastSeq, err := audit.LastSeqIn(filepath.Join(cfg.DataDir, auditDir))
		if err != nil {
			return fmt.Errorf("backup: the audit log: %w", err)
		}
		rules, _ := authority.Peek(authorityOptions(cfg, env.inService()))
		src := backupSource(cfg, snapshot, lastSeq, rules)
		src.AllowMissing = allowMissing
		made, err = backup.Write(w, src)
		return err
	}
	if err := probeOffline(db); errors.Is(err, store.ErrInUse) {
		from = "server"
		if cfg.Output != config.OutputJSON {
			fmt.Fprintf(env.Stderr, "%s is in use; asking the WeiStack on port %d for the backup\n", db, cfg.Port)
		}
		write = func(w io.Writer) (err error) {
			made, err = backupFromServer(ctx, cfg, env, w, allowMissing)
			return err
		}
	} else if err != nil {
		return dataError(err)
	}

	if file == "-" {
		if err := write(env.Stdout); err != nil {
			return dataError(err)
		}
		noteMissing(env, "the backup does not have the data of %d stored items, which is missing: %s\n", made)
		return nil
	}
	dest := file
	if outFile != "" {
		f, err := openExclusiveOutFile(outFile)
		if err != nil {
			return err
		}
		if werr := write(f); werr != nil {
			_ = f.Close()
			_ = os.Remove(outFile)
			return dataError(fmt.Errorf("backup: %w", werr))
		}
		if cerr := errors.Join(f.Sync(), f.Close()); cerr != nil {
			_ = os.Remove(outFile)
			return dataError(fmt.Errorf("backup: %w", cerr))
		}
		dest = outFile
	} else if err := writeArchive(file, write, func(err error) {
		fmt.Fprintf(env.Stderr, "the backup is complete, but may not survive a power loss yet: %v\n", err)
	}); err != nil {
		return dataError(fmt.Errorf("backup: %w", err))
	}
	noteMissing(env, "the backup does not have the data of %d stored items, which is missing: %s\n", made)
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, backupOutput{
			File:    dest,
			DataDir: cfg.DataDir,
			From:    from,

			MissingCount: made.MissingCount,
			Missing:      made.Missing,
		})
	}
	fmt.Fprintf(env.Stderr, "backed up %s to %s\n", cfg.DataDir, dest)
	return nil
}

// probeOffline reports store.ErrInUse when a process has db open.
func probeOffline(db string) error {
	return store.SnapshotFile(db, func(store.Snapshot) error { return nil })
}

// noteMissing says with format what a backup lacks, if it lacks anything.
func noteMissing(env Env, format string, m backup.Manifest) {
	if m.MissingCount > 0 && env.Stderr != nil {
		fmt.Fprintf(env.Stderr, format, m.MissingCount, m.MissingItems(true))
	}
}

const missingInBackup = "this backup was made without the data of %d stored items, which was missing already: %s\n"

// backupFromServer writes the running WeiStack's backup to w and returns its
// manifest.
func backupFromServer(ctx context.Context, cfg config.Config, env Env, w io.Writer, allowMissing bool) (backup.Manifest, error) {
	path := adminPrefixPath + "/backup"
	if allowMissing {
		path += "?allow_missing=true"
	}
	res, err := adminRequest(ctx, cfg, env, http.MethodGet, path, "")
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("backup: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		return backup.Manifest{}, apiError(res.StatusCode, out, res.Header.Get(apierr.HintHeader),
			fmt.Errorf("backup: the WeiStack on port %d answered %s: %s", cfg.Port, res.Status, bytes.TrimSpace(out)))
	}
	// The manifest comes first, and is far smaller than this.
	var start bytes.Buffer
	if _, err := io.CopyN(io.MultiWriter(w, &start), res.Body, 1<<18); err != nil && !errors.Is(err, io.EOF) {
		return backup.Manifest{}, err
	}
	if _, err := io.Copy(w, res.Body); err != nil {
		return backup.Manifest{}, err
	}
	m, err := backup.ReadManifest(&start)
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("backup: what the WeiStack on port %d sent is not a backup: %w", cfg.Port, err)
	}
	return m, nil
}

const restoredAgentsNote = "agents revoked or suspended since this backup was made work again: " +
	"revoke them again with weistack agent revoke NAME -now, or suspend them with weistack agent suspend NAME"

// noteRestoredRules says that approval rules were not restored, where the
// backup comes from a WeiStack that had some and this one has none.
func noteRestoredRules(env Env, cfg config.Config, m backup.Manifest) {
	if !m.ApprovalRules || env.Stderr == nil {
		return
	}
	if _, usable := authority.Peek(authorityOptions(cfg, env.inService())); usable {
		return
	}
	apply := "weistack approvals rules apply FILE"
	if env.inService() {
		apply = "sudo weistack approvals rules apply - -service < FILE"
	}
	fmt.Fprintf(env.Stderr, "approval rules were in use when this backup was made; a backup never holds them, and there are none in %s: "+
		"until you apply yours again with %s, no call waits for a person's approval\n", tlsDir(cfg), apply)
}

// notePartialRestores names what killed restores into dir left behind. It
// removes nothing: another restore may be running.
func notePartialRestores(env Env, dir string) {
	if env.Stderr == nil {
		return
	}
	for _, p := range backup.Partial(dir) {
		fmt.Fprintf(env.Stderr, "%s is left over from a restore that was stopped, and can hold a vault key; "+
			"nothing uses it: remove it, unless another restore is running now\n", p)
	}
}

// restoreCommand unpacks an archive into the data directory, which must
// be missing or empty: weistack restore FILE [flags].
func restoreCommand(ctx context.Context, env Env) error {
	cfg, rest, help, err := loadConfigArgs(env.Args[1:], env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if step, stamp, ok := env.serviceStep(); ok {
		switch step {
		case "unpack":
			return restoreServiceUnpack(env, cfg, stamp)
		case "swap":
			return restoreServiceSwap(env, stamp)
		case "review":
			return restoreServiceReview(ctx, env, cfg, stamp)
		default:
			return usageError(fmt.Errorf("unknown restore step %q", step))
		}
	}
	if len(rest) != 1 {
		return usageError(errors.New("usage: weistack restore FILE [flags]; the data goes to -data-dir, which must be missing or empty"))
	}
	file := rest[0]
	r := env.stdinReader()
	if file != "-" {
		f, err := os.Open(file) //nolint:gosec // the operator's archive
		if err != nil {
			return dataError(fmt.Errorf("restore: %w", err))
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	archive := filepath.Base(file)
	if file == "-" {
		archive = "stdin"
	}
	notePartialRestores(env, cfg.DataDir)
	m, err := backup.Restore(r, cfg.DataDir, store.FormatVersion, markAs(archive, time.Now))
	if err != nil {
		return dataError(err)
	}
	if cfg.Output == config.OutputJSON {
		fmt.Fprintln(env.Stderr, restoredAgentsNote)
		noteRestoredRules(env, cfg, m)
		noteMissing(env, missingInBackup, m)
		return writeJSON(env.Stdout, restoreOutput{
			DataDir:  cfg.DataDir,
			MadeBy:   m.Version,
			MadeAt:   m.Created.UTC().Format(time.RFC3339),
			VaultKey: m.VaultKey,
			// Add-only: older scripts ignore it.
			AuditLastSeq: m.AuditLastSeq,
		})
	}
	fmt.Fprintf(env.Stderr, "restored a backup made by WeiStack %s on %s into %s; start WeiStack with -persist -data-dir %s\n",
		m.Version, m.Created.Format(time.RFC3339), cfg.DataDir, cfg.DataDir)
	if !m.VaultKey {
		fmt.Fprintln(env.Stderr, "the backup holds no vault key: it was kept apart (-vault-key-file); start WeiStack with that same key file")
	}
	fmt.Fprintln(env.Stderr, restoredAgentsNote)
	noteRestoredRules(env, cfg, m)
	noteMissing(env, missingInBackup, m)
	return nil
}

// markAs returns what marks unpacked data for the audit log before it is in
// its place, so that no restore is there without its mark.
func markAs(archive string, now func() time.Time) func(string, backup.Manifest) error {
	return func(dir string, m backup.Manifest) error {
		err := markRestored(dir, restoredMark{Archive: archive, AuditLastSeq: m.AuditLastSeq, Time: now().UTC()})
		if err != nil {
			return fmt.Errorf("marking the restore for the audit log: %w", err)
		}
		return nil
	}
}

func restoreServiceUnpack(env Env, cfg config.Config, stamp string) error {
	dest := filepath.Join(env.serviceStateDir(), "data.restoring-"+stamp)
	notePartialRestores(env, filepath.Join(env.serviceStateDir(), "data"))
	m, err := backup.Restore(env.stdinReader(), dest, store.FormatVersion, markAs("stdin", env.serviceNow))
	if err != nil {
		_ = os.RemoveAll(dest)
		return dataError(err)
	}
	if !m.VaultKey {
		_ = os.RemoveAll(dest)
		return dataError(errors.New("the archive holds no vault key (it was made with -vault-key-file), so the service could not unseal it"))
	}
	if cfg.Output != config.OutputJSON && env.Stderr != nil {
		fmt.Fprintf(env.Stderr, "unpacked a backup made by WeiStack %s on %s into %s\n",
			m.Version, m.Created.UTC().Format(time.RFC3339), dest)
	}
	noteRestoredRules(env, cfg, m)
	noteMissing(env, missingInBackup, m)
	return nil
}

func pathExists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func restoreServiceSwap(env Env, stamp string) error {
	stateDir := env.serviceStateDir()
	dataDir := filepath.Join(stateDir, "data")
	restoringDir := filepath.Join(stateDir, "data.restoring-"+stamp)
	beforeDir := filepath.Join(stateDir, "data.before-restore-"+stamp)
	failedDir := filepath.Join(stateDir, "data.failed-restore-"+stamp)

	hasRestoring, err := pathExists(restoringDir)
	if err != nil {
		return dataError(fmt.Errorf("restore swap: inspecting %s: %w", restoringDir, err))
	}
	if hasRestoring {
		hasData, err := pathExists(dataDir)
		if err != nil {
			return dataError(fmt.Errorf("restore swap: inspecting %s: %w", dataDir, err))
		}
		movedOld := false
		if hasData {
			if err := os.Rename(dataDir, beforeDir); err != nil {
				return dataError(fmt.Errorf("restore swap: moving %s to %s: %w", dataDir, beforeDir, err))
			}
			movedOld = true
		}
		if err := os.Rename(restoringDir, dataDir); err != nil {
			if movedOld {
				_ = os.Rename(beforeDir, dataDir)
			}
			return dataError(fmt.Errorf("restore swap: moving %s to %s: %w", restoringDir, dataDir, err))
		}
		if err := syncDir(stateDir); err != nil {
			return dataError(fmt.Errorf("restore swap: syncing %s: %w", stateDir, err))
		}
		return nil
	}

	hasBefore, err := pathExists(beforeDir)
	if err != nil {
		return dataError(fmt.Errorf("restore swap: inspecting %s: %w", beforeDir, err))
	}
	if hasBefore {
		hasData, err := pathExists(dataDir)
		if err != nil {
			return dataError(fmt.Errorf("restore swap: inspecting %s: %w", dataDir, err))
		}
		movedFailed := false
		if hasData {
			if err := os.Rename(dataDir, failedDir); err != nil {
				return dataError(fmt.Errorf("restore undo: moving %s to %s: %w", dataDir, failedDir, err))
			}
			movedFailed = true
		}
		if err := os.Rename(beforeDir, dataDir); err != nil {
			if movedFailed {
				_ = os.Rename(failedDir, dataDir)
			}
			return dataError(fmt.Errorf("restore undo: moving %s to %s: %w", beforeDir, dataDir, err))
		}
		if err := syncDir(stateDir); err != nil {
			return dataError(fmt.Errorf("restore undo: syncing %s: %w", stateDir, err))
		}
		return nil
	}

	return dataError(fmt.Errorf("nothing to swap for %s", stamp))
}

type reviewPending struct {
	Restored              string `json:"restored"`
	Stamp                 string `json:"stamp"`
	Accounts              int    `json:"accounts"`
	IAMUsers              int    `json:"iam_users"`
	AccessKeys            int    `json:"access_keys"`
	Agencies              int    `json:"agencies"`
	Agents                int    `json:"agents"`
	OtherAccountsReviewed bool   `json:"other_accounts_reviewed"`
}

type reviewItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type reviewItems struct {
	Accounts   []reviewItem `json:"accounts"`
	Users      []reviewItem `json:"users"`
	AccessKeys []reviewItem `json:"access_keys"`
	Agencies   []reviewItem `json:"agencies"`
	Agents     []reviewItem `json:"agents"`
}

type reviewJSONOutput struct {
	reviewPending
	Items reviewItems `json:"items"`
}

func restoreServiceReview(ctx context.Context, env Env, cfg config.Config, stamp string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	c, err := newAgentClient(cfg, env)
	if err != nil {
		return err
	}

	// 1. Accounts.
	var acctResp struct {
		Accounts []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"accounts"`
	}
	if err := c.call(ctx, http.MethodGet, adminPrefixPath+"/accounts", nil, &acctResp); err != nil {
		return err
	}

	// 2. IAM v5 users (paginated).
	type reviewUser struct {
		UserID   string `json:"user_id"`
		UserName string `json:"user_name"`
	}
	var users []reviewUser
	for marker := ""; ; {
		p := "/iam/v5/users"
		if marker != "" {
			p += "?marker=" + url.QueryEscape(marker)
		}
		var page struct {
			Users    []reviewUser `json:"users"`
			PageInfo struct {
				NextMarker string `json:"next_marker"`
			} `json:"page_info"`
		}
		if err := c.call(ctx, http.MethodGet, p, nil, &page); err != nil {
			return err
		}
		users = append(users, page.Users...)
		if page.PageInfo.NextMarker == "" {
			break
		}
		marker = page.PageInfo.NextMarker
	}

	// 3. Access keys per user (paginated).
	type reviewKey struct {
		AccessKeyID string
		UserName    string
		Status      string
	}
	var keys []reviewKey
	for _, u := range users {
		userLabel := u.UserName
		if userLabel == "" {
			userLabel = u.UserID
		}
		for marker := ""; ; {
			p := "/iam/v5/users/" + url.PathEscape(u.UserID) + "/access-keys"
			if marker != "" {
				p += "?marker=" + url.QueryEscape(marker)
			}
			var page struct {
				AccessKeys []struct {
					AccessKeyID string `json:"access_key_id"`
					Status      string `json:"status"`
				} `json:"access_keys"`
				PageInfo struct {
					NextMarker string `json:"next_marker"`
				} `json:"page_info"`
			}
			if err := c.call(ctx, http.MethodGet, p, nil, &page); err != nil {
				return err
			}
			for _, k := range page.AccessKeys {
				keys = append(keys, reviewKey{
					AccessKeyID: k.AccessKeyID,
					UserName:    userLabel,
					Status:      k.Status,
				})
			}
			if page.PageInfo.NextMarker == "" {
				break
			}
			marker = page.PageInfo.NextMarker
		}
	}

	// 4. IAM v5 agencies (paginated).
	type reviewAgency struct {
		AgencyID   string `json:"agency_id"`
		AgencyName string `json:"agency_name"`
	}
	var agencies []reviewAgency
	for marker := ""; ; {
		p := "/iam/v5/agencies"
		if marker != "" {
			p += "?marker=" + url.QueryEscape(marker)
		}
		var page struct {
			Agencies []reviewAgency `json:"agencies"`
			PageInfo struct {
				NextMarker string `json:"next_marker"`
			} `json:"page_info"`
		}
		if err := c.call(ctx, http.MethodGet, p, nil, &page); err != nil {
			return err
		}
		agencies = append(agencies, page.Agencies...)
		if page.PageInfo.NextMarker == "" {
			break
		}
		marker = page.PageInfo.NextMarker
	}

	// 5. Agents.
	var agentsResp struct {
		Agents []agents.Record `json:"agents"`
	}
	if err := c.call(ctx, http.MethodGet, adminPrefixPath+"/agents", nil, &agentsResp); err != nil {
		return err
	}

	summary := reviewPending{
		Restored:              env.serviceNow().UTC().Truncate(time.Second).Format(time.RFC3339),
		Stamp:                 stamp,
		Accounts:              len(acctResp.Accounts),
		IAMUsers:              len(users),
		AccessKeys:            len(keys),
		Agencies:              len(agencies),
		Agents:                len(agentsResp.Agents),
		OtherAccountsReviewed: len(acctResp.Accounts) <= 1,
	}

	if err := writeReviewPending(env.serviceStateDir(), summary); err != nil {
		return dataError(fmt.Errorf("restore review: writing review-pending.json: %w", err))
	}

	if cfg.Output == config.OutputJSON {
		items := reviewItems{
			Accounts:   make([]reviewItem, 0, len(acctResp.Accounts)),
			Users:      make([]reviewItem, 0, len(users)),
			AccessKeys: make([]reviewItem, 0, len(keys)),
			Agencies:   make([]reviewItem, 0, len(agencies)),
			Agents:     make([]reviewItem, 0, len(agentsResp.Agents)),
		}
		for _, a := range acctResp.Accounts {
			items.Accounts = append(items.Accounts, reviewItem{ID: a.ID, Name: a.Name})
		}
		for _, u := range users {
			items.Users = append(items.Users, reviewItem{ID: u.UserID, Name: u.UserName})
		}
		for _, k := range keys {
			items.AccessKeys = append(items.AccessKeys, reviewItem{ID: k.AccessKeyID, Name: k.UserName})
		}
		for _, ag := range agencies {
			items.Agencies = append(items.Agencies, reviewItem{ID: ag.AgencyID, Name: ag.AgencyName})
		}
		for _, ag := range agentsResp.Agents {
			items.Agents = append(items.Agents, reviewItem{ID: ag.Name, Name: ag.Name})
		}
		return writeJSON(env.Stdout, reviewJSONOutput{
			reviewPending: summary,
			Items:         items,
		})
	}

	if env.Stdout != nil {
		for _, a := range acctResp.Accounts {
			fmt.Fprintf(env.Stdout, "account %s %s\n", a.ID, a.Name)
		}
		for _, u := range users {
			fmt.Fprintf(env.Stdout, "user %s %s\n", u.UserID, u.UserName)
		}
		for _, k := range keys {
			fmt.Fprintf(env.Stdout, "key %s of %s (%s)\n", k.AccessKeyID, k.UserName, k.Status)
		}
		for _, ag := range agencies {
			fmt.Fprintf(env.Stdout, "agency %s %s\n", ag.AgencyID, ag.AgencyName)
		}
		for _, ag := range agentsResp.Agents {
			fmt.Fprintf(env.Stdout, "agent %s (%s)\n", ag.Name, agentState(ag))
		}
		if len(acctResp.Accounts) > 1 {
			fmt.Fprintf(env.Stdout, "%d other accounts were restored; their users and keys are not listed\n", len(acctResp.Accounts)-1)
		}
		fmt.Fprintf(env.Stdout, "restored review: %d accounts, %d users, %d access keys, %d agencies, %d agents\n",
			summary.Accounts, summary.IAMUsers, summary.AccessKeys, summary.Agencies, summary.Agents)
	}
	return nil
}

func writeReviewPending(stateDir string, summary reviewPending) error {
	raw, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stateDir, ".review-pending-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(stateDir, "review-pending.json"))
}
