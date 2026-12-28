package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/services/obs"
)

func (i *instance) send(t *testing.T, method, path string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+i.addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

// TestDataBudget: uploads stop at -max-data-bytes, with 507, and space
// freed by deletes can be used again.
func TestDataBudget(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_MAX_DATA_BYTES": "1048576"}) // 1 MiB
	if status, body := inst.send(t, http.MethodPut, "/obs/budget-bucket", nil); status != http.StatusOK {
		t.Fatalf("create bucket = %d %s", status, body)
	}
	small := bytes.Repeat([]byte("x"), 256<<10)
	if status, body := inst.send(t, http.MethodPut, "/obs/budget-bucket/a", small); status != http.StatusOK {
		t.Fatalf("a 256 KiB object = %d %s", status, body)
	}
	big := bytes.Repeat([]byte("y"), 1<<20)
	status, body := inst.send(t, http.MethodPut, "/obs/budget-bucket/b", big)
	if status != http.StatusInsufficientStorage || !strings.Contains(body, "WeiStack.0507") {
		t.Fatalf("a 1 MiB object over the limit = %d %s", status, body)
	}
	if status, _ := inst.send(t, http.MethodHead, "/obs/budget-bucket/b", nil); status != http.StatusNotFound {
		t.Fatalf("the refused object exists: %d", status)
	}
	// Fill the rest, to within a few bytes.
	n := 0
	for _, size := range []int{256 << 10, 16 << 10, 512, 16} {
		for {
			n++
			status, _ := inst.send(t, http.MethodPut, "/obs/budget-bucket/fill-"+strconv.Itoa(n), bytes.Repeat([]byte("z"), size))
			if status == http.StatusInsufficientStorage {
				break
			}
			if n > 200 {
				t.Fatal("the data never filled up")
			}
		}
	}
	// Other services refuse new resources too, in their own error style.
	_, services := inst.get(t, "/_weistack/services")
	var info struct {
		ProjectID string `json:"project_id"`
	}
	if err := json.Unmarshal([]byte(services), &info); err != nil {
		t.Fatal(err)
	}
	status, body = inst.send(t, http.MethodPost, "/vpc/v1/"+info.ProjectID+"/vpcs", []byte(`{"vpc":{"name":"full","cidr":"10.0.0.0/16"}}`))
	if status != http.StatusInsufficientStorage || !strings.Contains(body, "WeiStack.0507") {
		t.Fatalf("a VPC once the data is full = %d %s", status, body)
	}
	if status, _ := inst.send(t, http.MethodDelete, "/obs/budget-bucket/a", nil); status != http.StatusNoContent {
		t.Fatalf("delete = %d", status)
	}
	// The audit log counts too, and has grown by the requests since: the
	// space freed takes half the object back, not all of it.
	if status, body := inst.send(t, http.MethodPut, "/obs/budget-bucket/again", small[:len(small)/2]); status != http.StatusOK {
		t.Fatalf("an object after freeing space = %d %s", status, body)
	}
}

// wantFull checks that WeiStack refuses a new VPC because its data is full.
func (i *instance) wantFull(t *testing.T, project string) {
	t.Helper()
	status, body := i.send(t, http.MethodPost, "/vpc/v1/"+project+"/vpcs", []byte(`{"vpc":{"name":"full","cidr":"10.0.0.0/16"}}`))
	if status != http.StatusInsufficientStorage || !strings.Contains(body, "WeiStack.0507") {
		t.Fatalf("a new VPC on a full store = %d %s", status, body)
	}
}

// TestFullStoreStartsAgain: a full WeiStack starts, says what is full and
// what exists, and takes data again once something is deleted.
func TestFullStoreStartsAgain(t *testing.T) {
	t.Parallel()
	vars := map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": t.TempDir()}
	inst := startInstance(t, vars)
	project := inst.projectID(t)
	keypairs := "/kms/v3/" + project + "/keypairs"
	keypair := []byte(`{"keypair":{"name":"kept"}}`)
	for _, c := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPut, "/obs/full-bucket", nil},
		{http.MethodPut, "/obs/full-bucket/big", bytes.Repeat([]byte("x"), 4<<20)},
		{http.MethodPost, keypairs, keypair},
	} {
		if status, body := inst.send(t, c.method, c.path, c.body); status != http.StatusOK {
			t.Fatalf("%s %s = %d %s", c.method, c.path, status, body)
		}
	}
	conflict, conflictBody := inst.send(t, http.MethodPost, keypairs, keypair)
	if conflict < 400 {
		t.Fatalf("a second key pair of the same name = %d %s", conflict, conflictBody)
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	vars["WEISTACK_MAX_DATA_BYTES"] = strconv.Itoa(4 << 20)
	for range 2 {
		inst = startInstance(t, vars)
		inst.wantFull(t, project)
		if status, body := inst.send(t, http.MethodPost, keypairs, keypair); status != conflict {
			t.Fatalf("an existing key pair on a full store = %d %s, want %d %s", status, body, conflict, conflictBody)
		}
		if status, body := inst.get(t, "/iam/v3/projects"); status != http.StatusOK || !strings.Contains(body, project) {
			t.Fatalf("the projects of a full store = %d %s", status, body)
		}
		if err := inst.stop(t); err != nil {
			t.Fatal(err)
		}
	}

	inst = startInstance(t, vars)
	if status, body := inst.send(t, http.MethodDelete, "/obs/full-bucket/big", nil); status != http.StatusNoContent {
		t.Fatalf("delete = %d %s", status, body)
	}
	if status, body := inst.send(t, http.MethodPost, "/vpc/v1/"+project+"/vpcs", []byte(`{"vpc":{"name":"fits","cidr":"10.0.0.0/16"}}`)); status != http.StatusOK {
		t.Fatalf("a VPC after freeing space = %d %s", status, body)
	}
}

// TestFullStoreUpgrades: the data of every release starts although it is
// past the limit, also where the start adds records the data lacks: those
// that later releases brought, and another region's project.
func TestFullStoreUpgrades(t *testing.T) {
	t.Parallel()
	for version, dir := range releaseFixtures(t) {
		for _, region := range []string{"", "eu-west-101"} {
			t.Run(version+"/"+region, func(t *testing.T) {
				t.Parallel()
				vars := map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": copyFixture(t, dir), "WEISTACK_MAX_DATA_BYTES": "1"}
				if region != "" {
					vars["WEISTACK_REGION"] = region
				}
				inst := startInstance(t, vars)
				inst.wantFull(t, inst.projectID(t))
				if status, body := inst.get(t, "/iam/v3/users"); status != http.StatusOK || !strings.Contains(body, `"name"`) {
					t.Errorf("the users = %d %s", status, body)
				}
			})
		}
	}
}

// TestFullStoreResets: a reset makes the built-in records again even
// where the data stays past the limit.
func TestFullStoreResets(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": t.TempDir(), "WEISTACK_MAX_DATA_BYTES": "1"})
	if status, body := inst.send(t, http.MethodPost, "/_weistack/reset", nil); status != http.StatusOK {
		t.Fatalf("reset = %d %s", status, body)
	}
	if status, body := inst.get(t, "/iam/v3/users"); status != http.StatusOK || !strings.Contains(body, `"name"`) {
		t.Errorf("the users after a reset = %d %s", status, body)
	}
}

// TestFullStoreBacksUp: a full WeiStack makes a whole backup, and can be reset
// while a backup's client does not read. The bodies that the backup needs
// fill it until then.
func TestFullStoreBacksUp(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_MAX_DATA_BYTES"] = strconv.Itoa((heavyObjects + 4) * heavySize)
	inst := startInstance(t, vars)
	project := inst.projectID(t)
	mustOBS(t, inst, http.MethodPut, "hot", "")
	putHeavy(t, inst)
	for _, size := range []int{heavySize, 16 << 10, 512, 1} {
		for n := 0; ; n++ {
			code, out, err := obsCall(inst, http.MethodPut, "hot/fill"+strconv.Itoa(size)+"-"+strconv.Itoa(n), strings.Repeat("x", size))
			if err != nil {
				t.Fatal(err)
			}
			if code == http.StatusInsufficientStorage {
				break
			}
			if code != http.StatusOK || n > 500 {
				t.Fatalf("filling = %d %s", code, out)
			}
		}
	}
	inst.wantFull(t, project)

	running := startBackup(t, inst)
	reset := resetBackup(t, inst)
	if reset.MissingCount != 0 {
		t.Errorf("reset = %+v", reset)
	}
	if status, body := inst.get(t, "/iam/v3/users"); status != http.StatusOK || !strings.Contains(body, `"name"`) {
		t.Errorf("the users after the reset = %d %s", status, body)
	}
	mustOBS(t, inst, http.MethodPut, "hot", "")
	if code, out, err := obsCall(inst, http.MethodPut, "hot/more", strings.Repeat("x", heavySize)); err != nil || code != http.StatusInsufficientStorage {
		t.Errorf("an object while the backup runs = %d %s, %v", code, out, err)
	}
	fromReset := vars
	fromReset["WEISTACK_DATA_DIR"] = restoreInto(t, reset.Backup)
	for what, restored := range map[string]*instance{"running": running.restore(t), "reset": startInstance(t, fromReset)} {
		if got := mustOBS(t, restored, http.MethodGet, "hot/heavy0", ""); len(got) != heavySize {
			t.Errorf("%s: heavy0 has %d bytes", what, len(got))
		}
	}
	// The server ends the backup after its client has read all of it.
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if n := objectFiles(t, data); n != 0 {
		t.Errorf("%d object files are left", n)
	}
}

// TestFullStoreStartsWithKeptBodies: bodies that a killed WeiStack kept for a
// backup fill the limit. The next start removes them, and there is room.
func TestFullStoreStartsWithKeptBodies(t *testing.T) {
	t.Parallel()
	vars := persistVars(t.TempDir())
	data := vars["WEISTACK_DATA_DIR"]
	inst := startInstance(t, vars)
	project := inst.projectID(t)
	mustOBS(t, inst, http.MethodPut, "hot", "")
	mustOBS(t, inst, http.MethodPut, "hot/k", "still here")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	const body, limit = "abcdef", 4 << 20
	for file, size := range map[string]int{"ab/" + body: limit, obs.TempDir + "/kept-" + body: 0} {
		file = filepath.Join(data, objectsDir, filepath.FromSlash(file))
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, make([]byte, size), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	vars["WEISTACK_MAX_DATA_BYTES"] = strconv.Itoa(limit)
	inst = startInstance(t, vars)
	if n := objectFiles(t, data); n != 1 {
		t.Errorf("%d object files after the start, want 1", n)
	}
	if status, body := inst.send(t, http.MethodPost, "/vpc/v1/"+project+"/vpcs", []byte(`{"vpc":{"name":"fits","cidr":"10.0.0.0/16"}}`)); status != http.StatusOK {
		t.Errorf("a VPC after the start = %d %s", status, body)
	}
	if got := mustOBS(t, inst, http.MethodGet, "hot/k", ""); got != "still here" {
		t.Errorf("the object = %q", got)
	}
}

// TestDeletedRecordsFreeSpace: a WeiStack that is full of records, not
// objects, takes new ones once some are deleted, in the same run and after
// a restart.
func TestDeletedRecordsFreeSpace(t *testing.T) {
	t.Parallel()
	for _, restart := range []bool{false, true} {
		t.Run("restart="+strconv.FormatBool(restart), func(t *testing.T) {
			t.Parallel()
			vars := map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": t.TempDir(), "WEISTACK_MAX_DATA_BYTES": strconv.Itoa(4 << 20)}
			inst := startInstance(t, vars)
			project := inst.projectID(t)
			path := "/kms/v1/" + project + "/secrets"
			create := func(n int) int {
				status, _ := inst.send(t, http.MethodPost, path, []byte(`{"name":"s`+strconv.Itoa(n)+`","secret_string":"`+strings.Repeat("x", 30<<10)+`"}`))
				return status
			}
			n := 0
			for ; create(n) == http.StatusOK; n++ {
				if n > 500 {
					t.Fatal("the data never filled up")
				}
			}
			if n < 10 {
				t.Fatalf("only %d secrets were made", n)
			}
			if status := create(n); status != http.StatusInsufficientStorage {
				t.Fatalf("a secret past the limit = %d", status)
			}
			for i := range n / 2 {
				if status, body := inst.send(t, http.MethodDelete, path+"/s"+strconv.Itoa(i), nil); status != http.StatusNoContent {
					t.Fatalf("delete = %d %s", status, body)
				}
			}
			if restart {
				if err := inst.stop(t); err != nil {
					t.Fatal(err)
				}
				inst = startInstance(t, vars)
			}
			for i := range n / 4 {
				if status := create(n + i); status != http.StatusOK {
					t.Fatalf("secret %d of %d after deleting %d = %d", i, n/4, n/2, status)
				}
			}
		})
	}
}

// fullData is a data budget that a test spends and frees.
type fullData struct {
	spent   atomic.Bool
	refused atomic.Int64 // looks at the budget while it was spent
}

const fullDataMax = 1 << 40

func (f *fullData) budget() *budget.Budget {
	if f == nil {
		return nil
	}
	b := budget.New(fullDataMax)
	b.Track(func() int64 {
		if !f.spent.Load() {
			return 0
		}
		f.refused.Add(1)
		return fullDataMax
	})
	return b
}

// call sends one changing call of the approval cases: a delete on a full
// store, any other with room.
func (f *fullData) call(b *approvalBench, label, method, path, body string, acts, headers []string) string {
	b.t.Helper()
	b.waitIdle()
	deletes := method == http.MethodDelete || slices.ContainsFunc(append(acts, label), func(s string) bool {
		return strings.Contains(strings.ToLower(s), "delet")
	})
	f.spent.Store(deletes)
	defer f.spent.Store(false)
	status, out := b.do(b.user, method, path, body, headers...)
	if status == http.StatusInsufficientStorage && deletes {
		b.t.Errorf("%s: %s %s on a full store = %d %s", label, method, path, status, out)
		f.spent.Store(false)
		f.refused.Store(0)
		status, out = b.do(b.user, method, path, body, headers...) // for the cases after it
	}
	b.waitIdle()
	// What a delete leaves to the engine must not need room either.
	if n := f.refused.Swap(0); n != 0 && status/100 == 2 {
		b.t.Errorf("%s: %s %s was refused room %d times", label, method, path, n)
	}
	if deletes && status/100 != 2 {
		b.t.Errorf("%s: %s %s = %d %s", label, method, path, status, out)
	}
	return out
}

// TestEveryDeleteWorksOnAFullStore runs the cases of
// TestEveryChangeCanNeedApproval, which fails when an operation has none,
// so no service can forget it.
func TestEveryDeleteWorksOnAFullStore(t *testing.T) {
	t.Parallel()
	for name, run := range approvalCaseGroups {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run(newApprovalBenchWith(t, nil, &fullData{}))
		})
	}
}
