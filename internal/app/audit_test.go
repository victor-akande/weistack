package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
)

// auditEvents reads the log in a stopped or running WeiStack's data
// directory.
func auditEvents(t *testing.T, data string, f audit.Filter) []audit.Event {
	t.Helper()
	evs, _, err := audit.QueryDir(context.Background(), filepath.Join(data, auditDir), f)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// TestAuditLogInTheDataDirectory: with -persist the log is in the data
// directory, holds each request, and ends with a checkpoint at shutdown.
func TestAuditLogInTheDataDirectory(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	createVPC(t, inst, "audited")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	evs := auditEvents(t, data, audit.Filter{Operation: "CreateVpc"})
	if len(evs) != 1 || evs[0].Kind != audit.KindAPI || evs[0].Result.Status != http.StatusOK || evs[0].ProjectID != backupProject {
		t.Fatalf("CreateVpc events = %+v", evs)
	}
	key, err := auditKey(config.Config{DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := audit.Verify(filepath.Join(data, auditDir), key)
	if err != nil || rep.Checkpoints == 0 {
		t.Fatalf("Verify = %+v, %v; want a checkpoint written at shutdown", rep, err)
	}
	// The next start continues the chain.
	again := startInstance(t, persistVars(data))
	createVPC(t, again, "after-restart")
	if err := again.stop(t); err != nil {
		t.Fatal(err)
	}
	if next, err := audit.Verify(filepath.Join(data, auditDir), key); err != nil || next.LastSeq <= rep.LastSeq || next.FirstSeq != 1 {
		t.Fatalf("Verify after a restart = %+v, %v", next, err)
	}
}

// TestAuditLogWithoutPersist: the log is in a temporary directory,
// readable through the admin API, and removed at exit.
func TestAuditLogWithoutPersist(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, map[string]string{"WEISTACK_DATA_DIR": data})
	inst.projectID(t)
	_, body := inst.get(t, "/_weistack/audit?operation=ListServices")
	var page struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Events) != 1 {
		t.Fatalf("GET /_weistack/audit = %s, %v", body, err)
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, auditDir)); !os.IsNotExist(err) {
		t.Fatalf("the log went to the data directory without -persist: %v", err)
	}
}

// TestAuditCountsTowardTheDataBudget: the log's bytes count toward
// -max-data-bytes, but its own writes are never refused (D7).
func TestAuditCountsTowardTheDataBudget(t *testing.T) {
	t.Parallel()
	// The memory store's records are not counted and OBS holds nothing:
	// only the audit log grows toward this limit, one event a request.
	const limit, attempts = 16 << 10, 200
	inst := startInstance(t, map[string]string{"WEISTACK_MAX_DATA_BYTES": strconv.Itoa(limit)})
	p := inst.projectID(t)
	refused := false
	for i := 0; i < attempts && !refused; i++ {
		// Reads grow the log too, and stay clear of the VPC quota.
		for range 4 {
			inst.get(t, "/_weistack/health")
		}
		status, body := inst.send(t, http.MethodPost, "/vpc/v1/"+p+"/vpcs", []byte(`{"vpc":{"name":"v`+strconv.Itoa(i)+`","cidr":"10.0.0.0/16"}}`))
		switch {
		case status == http.StatusInsufficientStorage && strings.Contains(body, "WeiStack.0507"):
			refused = true
		case status != http.StatusOK:
			t.Fatalf("create VPC = %d %s", status, body)
		}
	}
	if !refused {
		t.Fatalf("the audit log's growth never reached -max-data-bytes %d", limit)
	}
	// The refused request's event, and this read's, are still recorded.
	_, body := inst.get(t, "/_weistack/audit?limit=1&operation=CreateVpc")
	var page struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Events) != 1 || page.Events[0].Result.Status != http.StatusInsufficientStorage {
		t.Fatalf("the refused request's event = %s, %v", body, err)
	}
}

func TestAuditVerifyCommand(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"] = tls
	inst := startInstance(t, vars)
	createVPC(t, inst, "verified")
	cmdVars := map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": tls}

	// While WeiStack runs: the files, with no lock.
	if res := runMain(t, cmdVars, "audit", "verify"); res.code != exitOK || !strings.Contains(res.stdout, "audit log intact") {
		t.Fatalf("verify while running: %+v", res)
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	res := runMain(t, cmdVars, "audit", "verify", "-output", "json")
	if res.code != exitOK {
		t.Fatalf("verify -output json: %+v", res)
	}
	out := decodeOneJSON[struct {
		Intact      bool   `json:"intact"`
		Dir         string `json:"dir"`
		Events      uint64 `json:"events"`
		FirstSeq    uint64 `json:"first_seq"`
		LastSeq     uint64 `json:"last_seq"`
		Segments    int    `json:"segments"`
		Checkpoints int    `json:"checkpoints"`
		Truncated   bool   `json:"truncated"`
	}](t, res.stdout)
	if !out.Intact || out.Events == 0 || out.LastSeq != out.Events || out.Checkpoints == 0 {
		t.Fatalf("verify JSON = %+v", out)
	}

	// Edit one event: verify names it, with exit code 5.
	target := auditEvents(t, data, audit.Filter{Operation: "CreateVpc"})[0]
	seg := segmentHolding(t, data, target.Seq)
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	edited := bytes.Replace(raw, []byte(`"operation":"CreateVpc"`), []byte(`"operation":"DeleteVpc"`), 1)
	if err := os.WriteFile(seg, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	res = runMain(t, cmdVars, "audit", "verify")
	if res.code != exitData || !strings.Contains(res.stderr, "event "+strconv.FormatUint(target.Seq, 10)+" does not verify") || !strings.Contains(res.stderr, "hint:") {
		t.Fatalf("verify of an edited log: %+v", res)
	}
	res = runMain(t, cmdVars, "audit", "verify", "-output", "json")
	if res.code != exitData || res.stdout != "" {
		t.Fatalf("verify -output json of an edited log: %+v", res)
	}
	tampered := decodeOneJSON[jsonErrorEnvelope](t, res.stderr)
	if e := tampered.Error; e.Kind != "tampered" || e.ExitCode != exitData || e.Seq == nil || *e.Seq != target.Seq || e.Hint == "" || e.Message == "" {
		t.Fatalf("verify JSON error = %+v (seq %v)", e, e.Seq)
	}

	// A wrong vault key fails the checkpoints.
	if err := os.WriteFile(seg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other-key.json")
	k, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := createJSON(other, k); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), vaultKeyFile)
	if err := os.Rename(filepath.Join(data, vaultKeyFile), moved); err != nil {
		t.Fatal(err)
	}
	if res := runMain(t, map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_VAULT_KEY_FILE": other}, "audit", "verify"); res.code != exitData || !strings.Contains(res.stderr, "MAC") {
		t.Fatalf("verify with another vault key: %+v", res)
	}
	// No key at all: a data error that says how to give it.
	res = runMain(t, cmdVars, "audit", "verify", "-output", "json")
	if e := decodeOneJSON[jsonErrorEnvelope](t, res.stderr).Error; res.code != exitData || e.Kind != "data" || !strings.Contains(e.Hint, "-vault-key-file") {
		t.Fatalf("verify without the vault key: %+v", res)
	}
	// With the key kept apart, as WeiStack is started.
	if res := runMain(t, map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_VAULT_KEY_FILE": moved}, "audit", "verify"); res.code != exitOK {
		t.Fatalf("verify with -vault-key-file: %+v", res)
	}
	// No log at all.
	if res := runMain(t, nil, "audit", "verify"); res.code != exitData {
		t.Fatalf("verify of an empty data directory: %+v", res)
	}
	if res := runMain(t, nil, "audit", "nothing"); res.code != exitUsage {
		t.Fatalf("an unknown audit command: %+v", res)
	}
}

// segmentHolding returns the segment of data's log that holds event seq.
func segmentHolding(t *testing.T, data string, seq uint64) string {
	t.Helper()
	segs, err := filepath.Glob(filepath.Join(data, auditDir, "*.seg"))
	if err != nil || len(segs) == 0 {
		t.Fatalf("segments: %v, %v", segs, err)
	}
	for i := len(segs) - 1; i >= 0; i-- {
		first, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(segs[i]), ".seg"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if first <= seq {
			return segs[i]
		}
	}
	t.Fatalf("no segment holds event %d", seq)
	return ""
}

func TestAuditTailCommand(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"] = tls
	inst := startInstance(t, vars)
	createVPC(t, inst, "tailed")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	cmdVars := map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": tls}
	all := auditEvents(t, data, audit.Filter{Limit: audit.MaxQueryLimit})

	// From the files: the newest n, oldest first.
	const n = 2
	res := runMain(t, cmdVars, "audit", "tail", "-n", strconv.Itoa(n))
	lines := strings.Split(strings.TrimSuffix(res.stdout, "\n"), "\n")
	if res.code != exitOK || len(lines) != n {
		t.Fatalf("tail -n %d: %+v", n, res)
	}
	newestEvent := all[0]
	if !strings.HasPrefix(lines[n-1], newestEvent.Time.UTC().Format(time.RFC3339Nano)) || !strings.Contains(lines[n-1], newestEvent.Op.Operation) {
		t.Fatalf("the last line is not the newest event %+v: %q", newestEvent, lines[n-1])
	}
	res = runMain(t, cmdVars, "audit", "tail", "-output", "json", "-n="+strconv.Itoa(len(all)+1))
	dec := json.NewDecoder(strings.NewReader(res.stdout))
	var got []audit.Event
	for dec.More() {
		var e audit.Event
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if res.code != exitOK || len(got) != len(all) || got[0].Seq != 1 || got[len(got)-1].Seq != newestEvent.Seq {
		t.Fatalf("tail -output json: %d events, %+v", len(got), res)
	}
	if res := runMain(t, cmdVars, "audit", "tail", "-n", "0"); res.code != exitUsage {
		t.Fatalf("tail -n 0: %+v", res)
	}

	// Without -persist, from the running WeiStack, and -follow.
	memVars := map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_IAM": "enforce", "WEISTACK_DATA_DIR": t.TempDir()}
	mem := startInstance(t, memVars)
	_, port, _ := net.SplitHostPort(mem.addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Env{Args: []string{"audit", "tail", "-follow", "-port", port},
			Getenv: func(k string) string { return memVars[k] }, Stdout: out, Stderr: &safeBuffer{}})
	}()
	// A request after tail started appears; tail's own reads do not.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "audit.started") {
		if time.Now().After(deadline) {
			t.Fatalf("tail printed no events: %q", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, _ := mem.get(t, "/_weistack/health"); status != http.StatusOK {
		t.Fatal("health")
	}
	for !strings.Contains(out.String(), "Health") {
		if time.Now().After(deadline) {
			t.Fatalf("tail -follow did not print a new event: %q", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("tail -follow: %v", err)
	}
	if strings.Count(out.String(), "ListAuditEvents") > 1 {
		t.Fatalf("tail -follow printed its own polls: %q", out.String())
	}
}

// TestRestoreIsAudited: a restored data directory records audit.restored
// at its next start, after the restored chain, which still verifies.
func TestRestoreIsAudited(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	createVPC(t, inst, "restored")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "audited.tar.gz")
	if _, err := runCommand(t, map[string]string{"WEISTACK_DATA_DIR": data}, "backup", archive); err != nil {
		t.Fatal(err)
	}
	lastSeq, err := audit.LastSeqIn(filepath.Join(data, auditDir))
	if err != nil || lastSeq == 0 {
		t.Fatalf("LastSeqIn = %d, %v", lastSeq, err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if _, err := runCommand(t, persistVars(restored), "restore", archive); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(restored, auditDir, audit.LockFile)); !os.IsNotExist(err) {
		t.Fatalf("the backup holds the log's lock file: %v", err)
	}
	again := startInstance(t, persistVars(restored))
	if err := again.stop(t); err != nil {
		t.Fatal(err)
	}
	evs := auditEvents(t, restored, audit.Filter{Operation: "audit.restored"})
	want := "archive=audited.tar.gz audit_last_seq=" + strconv.FormatUint(lastSeq, 10)
	if len(evs) != 1 || evs[0].Seq != lastSeq+1 || evs[0].Decision.Detail != want || evs[0].Kind != audit.KindSystem {
		t.Fatalf("audit.restored = %+v, want event %d with %q", evs, lastSeq+1, want)
	}
	if _, err := os.Stat(filepath.Join(restored, auditDir, restoredFile)); !os.IsNotExist(err) {
		t.Fatalf("the restore mark is still there: %v", err)
	}
	if res := runMain(t, map[string]string{"WEISTACK_DATA_DIR": restored}, "audit", "verify"); res.code != exitOK {
		t.Fatalf("verify of the restored log: %+v", res)
	}
}

// TestOnlineBackupNamesTheLastEvent: the online backup flushes the log
// and its manifest names the newest event.
func TestOnlineBackupNamesTheLastEvent(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"] = tls
	inst := startInstance(t, vars)
	createVPC(t, inst, "backed-up")
	restored := filepath.Join(t.TempDir(), "restored")
	archive := filepath.Join(t.TempDir(), "online.tar.gz")
	_, port, _ := net.SplitHostPort(inst.addr)
	if _, err := runCommand(t, map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": tls}, "backup", "-port", port, archive); err != nil {
		t.Fatal(err)
	}
	res := runMain(t, map[string]string{"WEISTACK_DATA_DIR": restored}, "restore", archive, "-output", "json")
	var out struct {
		AuditLastSeq uint64 `json:"audit_last_seq"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil || out.AuditLastSeq == 0 {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	// Every event up to it is in the archive.
	if seq, err := audit.LastSeqIn(filepath.Join(restored, auditDir)); err != nil || seq < out.AuditLastSeq {
		t.Fatalf("the archive's log ends at %d, before its manifest's %d: %v", seq, out.AuditLastSeq, err)
	}
	if evs := auditEvents(t, restored, audit.Filter{Operation: "CreateVpc"}); len(evs) != 1 {
		t.Fatalf("the archive's log does not hold the VPC's creation: %+v", evs)
	}
}

// TestNewerAuditFormatFailsStartup: a log written by a newer release
// stops WeiStack with a data error that says why.
func TestNewerAuditFormatFailsStartup(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	dir := filepath.Join(data, auditDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	newer := `{"format":` + strconv.Itoa(audit.FormatVersion+1) + `,"first_seq":1,"prev_hash":"` + strings.Repeat("0", 64) + `"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "0000000000000001.seg"), []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := persistVars(data)
	vars["WEISTACK_PORT"], vars["WEISTACK_TLS_DIR"] = "0", t.TempDir()
	res := runMain(t, vars, "-output", "json")
	e := decodeOneJSON[jsonErrorEnvelope](t, res.stderr).Error
	if res.code != exitData || !strings.Contains(e.Message, "newer") || !strings.Contains(e.Hint, "newer WeiStack") {
		t.Fatalf("start with a newer audit log: %+v", res)
	}
}

// TestDeletedAuditLogFailsStartup: a log deleted while WeiStack was
// stopped stops the next start with a data error naming the way on, and
// -audit-accept-loss starts once, recording the loss (#145).
func TestDeletedAuditLogFailsStartup(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"] = tls
	inst := startInstance(t, vars)
	createVPC(t, inst, "before")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(data, auditDir)); err != nil {
		t.Fatal(err)
	}

	vars["WEISTACK_PORT"] = "0"
	res := runMain(t, vars, "-output", "json")
	e := decodeOneJSON[jsonErrorEnvelope](t, res.stderr).Error
	if res.code != exitData || !strings.Contains(e.Message, "the log is gone") || !strings.Contains(e.Hint, "-audit-accept-loss") {
		t.Fatalf("start with the audit log deleted: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(data, auditDir)); err == nil {
		if seq, _ := audit.LastSeqIn(filepath.Join(data, auditDir)); seq != 0 {
			t.Fatalf("the refused start wrote %d events", seq)
		}
	}

	vars["WEISTACK_AUDIT_ACCEPT_LOSS"] = "1"
	inst = startInstance(t, vars)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	lost := auditEvents(t, data, audit.Filter{Operation: "audit.lost"})
	if len(lost) != 1 || !strings.Contains(lost[0].Decision.Detail, "reason=the log is gone") {
		t.Fatalf("audit.lost = %+v", lost)
	}

	// Anchored again: the next start, without the flag, is clean.
	delete(vars, "WEISTACK_AUDIT_ACCEPT_LOSS")
	inst = startInstance(t, vars)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
}
