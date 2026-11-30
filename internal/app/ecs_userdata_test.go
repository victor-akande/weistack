package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// post sends body as JSON, unsigned, and decodes the response into out.
func (i *instance) post(t *testing.T, path, body string, out any) {
	t.Helper()
	res, err := http.Post("http://"+i.addr+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode/100 != 2 {
		t.Fatalf("POST %s = %d %s", path, res.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("POST %s: decoding %s: %v", path, raw, err)
	}
}

// waitFor polls path until its body holds want.
func (i *instance) waitFor(t *testing.T, path, want string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, body := i.get(t, path)
		if strings.Contains(body, want) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s never held %s: %s", path, want, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// serverUserData returns the user_data ShowServer serves for id.
func (i *instance) serverUserData(t *testing.T, id string) string {
	t.Helper()
	_, body := i.get(t, "/ecs/v1/"+backupProject+"/cloudservers/"+id)
	var out struct {
		Server struct {
			UserData string `json:"OS-EXT-SRV-ATTR:user_data"`
		} `json:"server"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return out.Server.UserData
}

// backupFiles returns the files of a backup archive by name, uncompressed.
func backupFiles(t *testing.T, archive string) map[string][]byte {
	t.Helper()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr) //nolint:gosec // a test's own archive
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name] = b
	}
	if _, ok := files[databaseFile]; !ok {
		t.Fatalf("the backup holds no %s: %d files", databaseFile, len(files))
	}
	return files
}

// TestBackupHidesServerUserData: a server's user data, which often
// carries secrets, is sealed at rest, so a backup does not hold it in
// clear text, encoded or decoded; restored, it is still served.
func TestBackupHidesServerUserData(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	p := backupProject

	canary := canaryPrefix + "-user-data-password"
	script := "#cloud-config\nchpasswd:\n  list: |\n    root:" + canary + "\n"
	userData := base64.StdEncoding.EncodeToString([]byte(script))

	var vpc struct{ VPC struct{ ID string } }
	inst.post(t, "/vpc/v1/"+p+"/vpcs", `{"vpc":{"name":"ud-vpc","cidr":"192.168.0.0/16"}}`, &vpc)
	var subnet struct{ Subnet struct{ ID string } }
	inst.post(t, "/vpc/v1/"+p+"/subnets",
		`{"subnet":{"name":"ud-subnet","cidr":"192.168.1.0/24","gateway_ip":"192.168.1.1","vpc_id":"`+vpc.VPC.ID+`"}}`, &subnet)
	inst.waitFor(t, "/vpc/v1/"+p+"/subnets/"+subnet.Subnet.ID, `"status":"ACTIVE"`)
	var created struct {
		ServerIDs []string `json:"serverIds"`
	}
	inst.post(t, "/ecs/v1.1/"+p+"/cloudservers", `{"server":{"name":"ud-server",
		"imageRef":"455b5860-f96d-5d89-baaa-ec6adb758c5b","flavorRef":"s6.large.2","vpcid":"`+vpc.VPC.ID+`",
		"nics":[{"subnet_id":"`+subnet.Subnet.ID+`"}],"root_volume":{"volumetype":"GPSSD"},
		"user_data":"`+userData+`"}}`, &created)
	if len(created.ServerIDs) != 1 {
		t.Fatalf("server IDs = %v", created.ServerIDs)
	}
	id := created.ServerIDs[0]
	inst.waitFor(t, "/ecs/v1/"+p+"/cloudservers/"+id, `"status":"ACTIVE"`)
	if got := inst.serverUserData(t, id); got != userData {
		t.Fatalf("user_data = %q, want %q", got, userData)
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "user-data.tar.gz")
	if _, err := runCommand(t, map[string]string{"WEISTACK_DATA_DIR": data}, "backup", archive); err != nil {
		t.Fatal(err)
	}
	// Every file: the store, and the audit log that kept the responses
	// serving the user data back.
	segments := 0
	for name, b := range backupFiles(t, archive) {
		if strings.HasPrefix(name, auditDir+"/") {
			segments++
		}
		for _, secret := range []string{userData, canary} {
			if i := bytes.Index(b, []byte(secret)); i >= 0 {
				t.Errorf("%s in the backup holds the user data in clear text: …%s…", name, snippet(b, i))
			}
		}
	}
	if segments == 0 {
		t.Error("the backup holds no audit log: the test no longer checks it")
	}

	restored := filepath.Join(t.TempDir(), "restored")
	if _, err := runCommand(t, persistVars(restored), "restore", archive); err != nil {
		t.Fatal(err)
	}
	again := startInstance(t, persistVars(restored))
	if got := again.serverUserData(t, id); got != userData {
		t.Fatalf("restored user_data = %q, want %q", got, userData)
	}
}
