package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
)

// fixtureIDs are the resources testdata/upgrade/generate.sh created.
type fixtureIDs struct {
	Project       string `json:"project"`
	VPC           string `json:"vpc"`
	Subnet        string `json:"subnet"`
	SecurityGroup string `json:"security_group"`
	Server        string `json:"server"`
	ImageJob      string `json:"image_job"`
	Bucket        string `json:"bucket"`
	Object        string `json:"object"`
	BucketOwner   string `json:"bucket_owner"`
	RDS           string `json:"rds"`

	// From v0.3.0: identity, KMS, EIP, NAT, ELB and EVS data disks.
	User         string `json:"user"`
	AccessKey    string `json:"access_key"`
	SecretKey    string `json:"secret_key"`
	KMSKey       string `json:"kms_key"`
	CipherText   string `json:"cipher_text"`
	PlainText    string `json:"plain_text"`
	PublicIP     string `json:"public_ip"`
	NATGateway   string `json:"nat_gateway"`
	SNATRule     string `json:"snat_rule"`
	LoadBalancer string `json:"load_balancer"`
	Listener     string `json:"listener"`
	Pool         string `json:"pool"`
	Member       string `json:"member"`
	Volume       string `json:"volume"`
	Snapshot     string `json:"snapshot"`

	// From v0.4.0: KPS key pairs, sealed by the vault key and by the KMS
	// key, and a CSMS secret.
	Keypair               string `json:"keypair"`
	KeypairFingerprint    string `json:"keypair_fingerprint"`
	KMSKeypair            string `json:"kms_keypair"`
	KMSKeypairFingerprint string `json:"kms_keypair_fingerprint"`
	Secret                string `json:"secret"`
	SecretName            string `json:"secret_name"`
	SecretValue           string `json:"secret_value"`

	// From v0.5.0: a server with user data, which ECS keeps sealed, and a
	// CTS data tracker, with a tag, and a key event notification. The
	// release's audit log comes with them, in the data directory.
	UserDataServer   string `json:"user_data_server"`
	UserData         string `json:"user_data"`
	Tracker          string `json:"tracker"`
	TrackerName      string `json:"tracker_name"`
	TrackerBucket    string `json:"tracker_bucket"`
	Notification     string `json:"notification"`
	NotificationName string `json:"notification_name"`

	// From v0.6.0: agents, an SMN topic and its resources, and tags on
	// existing fixture resources.
	Agent                string `json:"agent"`
	AgentAgency          string `json:"agent_agency"`
	SuspendedAgent       string `json:"suspended_agent"`
	SuspendedAgentAgency string `json:"suspended_agent_agency"`
	SMNTopic             string `json:"smn_topic"`
	SMNTopicID           string `json:"smn_topic_id"`
	SMNTemplate          string `json:"smn_template"`
	SMNSubscription      string `json:"smn_subscription"`
	Image                string `json:"image"`

	// From v0.7.0: Config's recorder for the account, and its history of a
	// tagged VPC (created, renamed) and a key pair (created, deleted), up
	// to ConfigCommitSeq.
	Account         string `json:"account"`
	ConfigVPC       string `json:"config_vpc"`
	ConfigKeypair   string `json:"config_keypair"`
	ConfigCommitSeq uint64 `json:"config_commit_seq"`
}

// upgradeRehearsal names a data directory generate.sh wrote with a local
// binary (WEISTACK_FIXTURE_OUT/data), tested as one more release before a
// release's own fixture exists.
const upgradeRehearsal = "WEISTACK_UPGRADE_REHEARSAL"

// releaseFixtures lists every release's data directory, and the
// rehearsal's if one is named.
func releaseFixtures(t *testing.T) map[string]string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join("testdata", "upgrade", "v*", "data"))
	if err != nil || len(dirs) < 2 {
		t.Fatalf("release fixtures = %v, %v; want one per release", dirs, err)
	}
	fixtures := make(map[string]string, len(dirs)+1)
	for _, dir := range dirs {
		fixtures[filepath.Base(filepath.Dir(dir))] = dir
	}
	if dir := os.Getenv(upgradeRehearsal); dir != "" {
		fixtures["rehearsal"] = dir
	}
	return fixtures
}

// copyFixture copies a released data directory into a temp dir, so the
// test never changes the committed files.
func copyFixture(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func (i *instance) getAs(t *testing.T, path, authorization string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+i.addr+path, nil)
	req.Header.Set("Authorization", authorization)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// TestUpgradeFromReleasedData starts the current code on data written by
// every released version and reads all of it back.
func TestUpgradeFromReleasedData(t *testing.T) {
	t.Parallel()
	for version, dir := range releaseFixtures(t) {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			data := copyFixture(t, dir)
			raw, err := os.ReadFile(filepath.Join(data, "ids.json"))
			if err != nil {
				t.Fatal(err)
			}
			var ids fixtureIDs
			if err := json.Unmarshal(raw, &ids); err != nil {
				t.Fatal(err)
			}

			// As a user upgrades: the same flags, a newer binary. The
			// retention is raised so that the release's audit segments,
			// older than the default 30 days once the fixture is, stay
			// for the checks; pruning has its own tests.
			inst := startInstance(t, map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": data,
				"WEISTACK_AUDIT_RETENTION": "876000h"})
			if got := inst.projectID(t); got != ids.Project {
				t.Fatalf("project ID %s, want %s from the release's project_id file", got, ids.Project)
			}
			p := ids.Project
			expect := func(path string, wants ...string) {
				t.Helper()
				status, body := inst.get(t, path)
				if status != http.StatusOK {
					t.Fatalf("GET %s: %d %s", path, status, body)
				}
				for _, want := range wants {
					if !strings.Contains(body, want) {
						t.Errorf("GET %s lacks %s: %s", path, want, body)
					}
				}
			}
			expect("/vpc/v1/"+p+"/vpcs/"+ids.VPC, `"name":"fixture-vpc"`, `"status":"OK"`)
			expect("/vpc/v1/"+p+"/subnets/"+ids.Subnet, `"name":"fixture-subnet"`, `"status":"ACTIVE"`)
			expect("/vpc/v3/"+p+"/vpc/security-groups/"+ids.SecurityGroup, `"name":"fixture-sg"`, `"multiport":"22"`)
			expect("/ecs/v1/"+p+"/cloudservers/"+ids.Server, `"name":"fixture-server"`, `"status":"ACTIVE"`)
			expect("/evs/v2/"+p+"/cloudvolumes/detail?server_id="+ids.Server, `"status":"in-use"`, `"bootable":"true"`)
			expect("/rds/v3/"+p+"/instances?id="+ids.RDS, `"name":"fixture-mysql"`, `"status":"ACTIVE"`)

			// The inventory reads every scope of the release's data, and its
			// records.
			expect("/_weistack/inventory", `"id":"`+ids.VPC+`"`, `"id":"`+ids.Subnet+`"`, `"id":"`+ids.SecurityGroup+`"`)
			expect("/_weistack/inventory?type=vpc.vpcs&id="+ids.VPC, `"count":1`, `"name":"fixture-vpc"`, `"provisioning_state":"Succeeded"`)

			_, body := inst.get(t, "/ims/v1/"+p+"/jobs/"+ids.ImageJob)
			var job struct {
				Status   string `json:"status"`
				Entities struct {
					ImageID string `json:"image_id"`
				} `json:"entities"`
			}
			if err := json.Unmarshal([]byte(body), &job); err != nil || job.Status != "SUCCESS" || job.Entities.ImageID == "" {
				t.Fatalf("image job: %s", body)
			}
			expect("/ims/v2/images/"+job.Entities.ImageID, `"name":"fixture-image"`, `"status":"active"`)

			owner := "OBS " + ids.BucketOwner + ":c2ln"
			status, object := inst.getAs(t, "/obs/"+ids.Bucket+"/"+ids.Object, owner)
			if !strings.HasPrefix(object, "written by WeiStack v") {
				t.Fatalf("object: %d %q", status, object)
			}
			if want := "written by WeiStack " + version; version != "rehearsal" && (status != http.StatusOK || object != want) {
				t.Fatalf("object: %d %q, want %q", status, object, want)
			}

			if ids.User != "" {
				checkV03Resources(t, inst, p, ids)
			}
			if ids.Keypair != "" {
				checkV04Resources(t, inst, p, ids)
			}
			if ids.Tracker != "" {
				checkV05Resources(t, inst, p, ids)
			}
			if ids.Agent != "" {
				checkV06Resources(t, inst, p, ids)
			}
			if ids.ConfigVPC != "" {
				checkV07Resources(t, inst, p, ids)
			}

			// Writing still works, and a new ID does not collide.
			res, err := http.Post("http://"+inst.addr+"/vpc/v1/"+p+"/vpcs", "application/json",
				strings.NewReader(`{"vpc": {"name": "after-upgrade", "cidr": "10.9.0.0/16"}}`))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("creating a VPC after the upgrade: %d", res.StatusCode)
			}
			// Its activation is asynchronous even with no delay. One still
			// pending at the stop would run, and be audited, at the next start.
			waitProjectVPCStatus(t, inst, p, "after-upgrade", "OK")

			if err := inst.stop(t); err != nil {
				t.Fatalf("stopping: %v", err)
			}
			db, err := store.OpenBolt(filepath.Join(data, databaseFile))
			if err != nil {
				t.Fatal(err)
			}
			if v, err := db.Format(); err != nil || v != store.FormatVersion {
				t.Fatalf("format after the upgrade = %d, %v", v, err)
			}
			if ids.ConfigVPC != "" {
				checkV07Store(t, db, ids)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			checkUpgradeAudit(t, data, dir)
			if ids.Tracker != "" {
				checkV05Audit(t, data, dir, ids)
			}

			if ids.AccessKey != "" {
				// The user's secret key is sealed by the vault key: under
				// -iam=enforce, a request it signs is still accepted.
				enforced := startInstance(t, map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": data, "WEISTACK_IAM": "enforce"})
				path := "/iam/v3/auth/projects"
				req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+enforced.addr+path, nil)
				sigcheck.SignSDKHMAC(req, ids.AccessKey, ids.SecretKey, path, nil, time.Now())
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != http.StatusOK || !strings.Contains(string(body), p) {
					t.Fatalf("signed by the release's access key: %d %s", res.StatusCode, body)
				}
				if err := enforced.stop(t); err != nil {
					t.Fatalf("stopping: %v", err)
				}
			}
		})
	}
}

// checkV03Resources reads back what v0.3.0 added to the fixture, and
// decrypts with the release's KMS key, whose material the vault key seals.
func checkV03Resources(t *testing.T, inst *instance, p string, ids fixtureIDs) {
	t.Helper()
	expect := func(path string, wants ...string) {
		t.Helper()
		status, body := inst.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, status, body)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s lacks %s: %s", path, want, body)
			}
		}
	}
	expect("/iam/v3.0/OS-USER/users/"+ids.User, `"name":"fixture-user"`)
	expect("/iam/v3.0/OS-CREDENTIAL/credentials/"+ids.AccessKey, `"status":"active"`)
	expect("/vpc/v1/"+p+"/publicips/"+ids.PublicIP, `"status":"ACTIVE"`)
	expect("/nat/v2/"+p+"/nat_gateways/"+ids.NATGateway, `"name":"fixture-nat"`, `"status":"ACTIVE"`)
	expect("/nat/v2/"+p+"/snat_rules/"+ids.SNATRule, `"floating_ip_id":"`+ids.PublicIP+`"`, `"status":"ACTIVE"`)
	expect("/elb/v3/"+p+"/elb/loadbalancers/"+ids.LoadBalancer, `"name":"fixture-lb"`, `"provisioning_status":"ACTIVE"`)
	expect("/elb/v3/"+p+"/elb/listeners/"+ids.Listener, `"name":"fixture-listener"`, `"default_pool_id":"`+ids.Pool+`"`)
	expect("/elb/v3/"+p+"/elb/pools/"+ids.Pool+"/members/"+ids.Member, `"protocol_port":8080`)
	expect("/evs/v2/"+p+"/cloudvolumes/"+ids.Volume, `"name":"fixture-data"`, `"status":"in-use"`)
	expect("/evs/v2/"+p+"/cloudsnapshots/"+ids.Snapshot, `"name":"fixture-snapshot"`, `"status":"available"`)

	body, err := json.Marshal(map[string]string{"key_id": ids.KMSKey, "cipher_text": ids.CipherText})
	if err != nil {
		t.Fatal(err)
	}
	status, out := inst.send(t, http.MethodPost, "/kms/v1.0/"+p+"/kms/decrypt-data", body)
	if status != http.StatusOK || !strings.Contains(out, `"plain_text":"`+ids.PlainText+`"`) {
		t.Fatalf("decrypting with the release's KMS key: %d %s", status, out)
	}

	invStatus, invBody := inst.get(t, "/_weistack/inventory")
	if invStatus != http.StatusOK {
		t.Fatalf("GET /_weistack/inventory: %d %s", invStatus, invBody)
	}
	type invRelation struct {
		FromResourceID string `json:"from_resource_id"`
		ToResourceID   string `json:"to_resource_id"`
	}
	var inv struct {
		Resources []struct {
			ID        string        `json:"id"`
			Relations []invRelation `json:"relations"`
		} `json:"resources"`
	}
	if err := json.Unmarshal([]byte(invBody), &inv); err != nil {
		t.Fatalf("decoding inventory: %v\n%s", err, invBody)
	}
	seen := make(map[string]bool, len(inv.Resources))
	relationsByID := make(map[string][]invRelation, len(inv.Resources))
	for _, r := range inv.Resources {
		seen[r.ID] = true
		relationsByID[r.ID] = append(relationsByID[r.ID], r.Relations...)
	}
	for _, want := range []struct {
		label, id string
	}{
		{"PublicIP", ids.PublicIP},
		{"NATGateway", ids.NATGateway},
		{"SNATRule", ids.SNATRule},
		{"LoadBalancer", ids.LoadBalancer},
		{"Listener", ids.Listener},
		{"Pool", ids.Pool},
		{"Member", ids.Member},
		{"Volume", ids.Volume},
		{"Snapshot", ids.Snapshot},
		{"KMSKey", ids.KMSKey},
		{"User", ids.User},
	} {
		if !seen[want.id] {
			t.Errorf("inventory lacks %s %q", want.label, want.id)
		}
	}
	hasRelation := func(fromID, toID string) bool {
		for _, rel := range relationsByID[fromID] {
			if rel.FromResourceID == fromID && rel.ToResourceID == toID {
				return true
			}
		}
		return false
	}
	for _, want := range []struct {
		label, from, to string
	}{
		{"PublicIP -> NATGateway", ids.PublicIP, ids.NATGateway},
		{"Listener -> Pool", ids.Listener, ids.Pool},
		{"Member -> Pool", ids.Member, ids.Pool},
	} {
		if !hasRelation(want.from, want.to) {
			t.Errorf("inventory lacks relation %s (%s -> %s); got %+v",
				want.label, want.from, want.to, relationsByID[want.from])
		}
	}
}

// checkV04Resources opens what v0.4.0 sealed: each key pair's private key
// still matches its fingerprint, and the secret's value reads back.
func checkV04Resources(t *testing.T, inst *instance, p string, ids fixtureIDs) {
	t.Helper()
	for name, fingerprint := range map[string]string{ids.Keypair: ids.KeypairFingerprint, ids.KMSKeypair: ids.KMSKeypairFingerprint} {
		body, err := json.Marshal(map[string]any{"keypair": map[string]string{"name": name}})
		if err != nil {
			t.Fatal(err)
		}
		status, out := inst.send(t, http.MethodPost, "/kms/v3/"+p+"/keypairs/private-key/export", body)
		var exported struct {
			Keypair struct {
				PrivateKey string `json:"private_key"`
			} `json:"keypair"`
		}
		if status != http.StatusOK || json.Unmarshal([]byte(out), &exported) != nil {
			t.Fatalf("exporting the private key of %s: %d", name, status)
		}
		signer, err := ssh.ParsePrivateKey([]byte(exported.Keypair.PrivateKey))
		if err != nil {
			t.Fatalf("the private key of %s: %v", name, err)
		}
		if got := ssh.FingerprintLegacyMD5(signer.PublicKey()); got != fingerprint {
			t.Errorf("the private key of %s has fingerprint %s, want %s", name, got, fingerprint)
		}
	}

	status, out := inst.get(t, "/kms/v1/"+p+"/secrets/"+ids.SecretName+"/versions/latest")
	var version struct {
		Version struct {
			SecretString string `json:"secret_string"`
		} `json:"version"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(out), &version) != nil || version.Version.SecretString != ids.SecretValue {
		t.Fatalf("the secret's latest version: %d, want %q", status, ids.SecretValue)
	}

	for typ, id := range map[string]string{"kps.keypairs": ids.Keypair, "csms.secrets": ids.Secret} {
		status, body := inst.get(t, "/_weistack/inventory?type="+typ+"&id="+id)
		if status != http.StatusOK || !strings.Contains(body, `"count":1`) {
			t.Errorf("inventory of %s %s: %d %s", typ, id, status, body)
		}
	}
}

// checkV06Resources reads back the agents, SMN resources and tags added in
// v0.6.0.
func checkV06Resources(t *testing.T, inst *instance, p string, ids fixtureIDs) {
	t.Helper()
	expect := func(path string, wants ...string) {
		t.Helper()
		status, body := inst.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, status, body)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s lacks %s: %s", path, want, body)
			}
		}
	}
	expect("/_weistack/agents/"+ids.Agent, `"name":"`+ids.Agent+`"`, `"agency_id":"`+ids.AgentAgency+`"`, `"policy":"readonly"`)
	if _, body := inst.get(t, "/_weistack/agents/"+ids.Agent); strings.Contains(body, `"suspended"`) {
		t.Errorf("the active agent came back suspended: %s", body)
	}
	expect("/_weistack/agents/"+ids.SuspendedAgent, `"name":"`+ids.SuspendedAgent+`"`, `"agency_id":"`+ids.SuspendedAgentAgency+`"`,
		`"suspended":true`, `"suspended_by":"administrator"`)
	expect("/smn/v2/"+p+"/notifications/topics/"+ids.SMNTopic, `"name":"fixture-topic"`)
	expect("/smn/v2/"+p+"/notifications/topics/"+ids.SMNTopic+"/attributes", `"introduction":"fixture introduction"`)
	expect("/smn/v2/"+p+"/smn_topic/"+ids.SMNTopicID+"/tags", `"key":"fixture"`, `"value":"v0.6"`)
	expect("/smn/v2/"+p+"/notifications/message_template/"+ids.SMNTemplate, `"message_template_name":"fixture-template"`, `"content":"Hello {name}"`)
	expect("/smn/v2/"+p+"/notifications/subscriptions?topic_urn="+ids.SMNTopic, `"subscription_urn":"`+ids.SMNSubscription+`"`)
	for path := range map[string]struct{}{
		"/vpc/v2.0/" + p + "/vpcs/" + ids.VPC + "/tags":                      {},
		"/vpc/v2.0/" + p + "/subnets/" + ids.Subnet + "/tags":                {},
		"/vpc/v2.0/" + p + "/security-groups/" + ids.SecurityGroup + "/tags": {},
		"/ims/v2/" + p + "/images/" + ids.Image + "/tags":                    {},
		"/rds/v3/" + p + "/instances/" + ids.RDS + "/tags":                   {},
	} {
		expect(path, `"key":"fixture"`, `"value":"v0.6"`)
	}
}

// checkV05Resources reads back what v0.5.0 added: the server's user
// data, which the vault key seals, and the CTS tracker, its tag and the
// notification.
func checkV05Resources(t *testing.T, inst *instance, p string, ids fixtureIDs) {
	t.Helper()
	expect := func(path string, wants ...string) {
		t.Helper()
		status, body := inst.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, status, body)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s lacks %s: %s", path, want, body)
			}
		}
	}
	// The response holds the user data, so a failure names only the
	// field, as for the other sealed values.
	status, body := inst.get(t, "/ecs/v1/"+p+"/cloudservers/"+ids.UserDataServer)
	if status != http.StatusOK || !strings.Contains(body, `"OS-EXT-SRV-ATTR:user_data":"`+ids.UserData+`"`) {
		t.Errorf("the server's user data after the upgrade: %d, not the release's", status)
	}
	expect("/cts/v3/"+p+"/trackers?tracker_name="+ids.TrackerName,
		`"id":"`+ids.Tracker+`"`, `"data_bucket_name":"`+ids.Bucket+`"`, `"bucket_name":"`+ids.TrackerBucket+`"`)
	expect("/cts/v3/"+p+"/cts-tracker/"+ids.Tracker+"/tags", `"key":"fixture"`)
	expect("/cts/v3/"+p+"/notifications/smn?notification_name="+ids.NotificationName,
		`"notification_id":"`+ids.Notification+`"`, `"trace_names":["deleteVpc"]`)
}

// checkV05Audit checks the release's audit log after the upgrade: its
// events are still there, the new code's events follow them in one chain
// (checkUpgradeAudit verifies it), and no file of the release holds the
// server's user data in the clear.
func checkV05Audit(t *testing.T, data, fixture string, ids fixtureIDs) {
	t.Helper()
	created := auditEvents(t, data, audit.Filter{Operation: "CreateVpc", ResourceID: ids.VPC})
	if len(created) != 1 {
		t.Fatalf("the release's CreateVpc events for %s = %d, want 1", ids.VPC, len(created))
	}
	after := auditEvents(t, data, audit.Filter{Operation: "CreateVpc", Since: created[0].Recorded.Add(time.Nanosecond)})
	if len(after) == 0 {
		t.Fatal("no CreateVpc event after the upgrade")
	}
	for _, ev := range after {
		if ev.Seq <= created[0].Seq {
			t.Errorf("event %d after the upgrade does not follow the release's %d", ev.Seq, created[0].Seq)
		}
	}
	// The object the release wrote while its data tracker was on.
	if traced := auditEvents(t, data, audit.Filter{Operation: "PutObject", ResourceID: ids.Bucket + ":notes/traced.txt"}); len(traced) != 1 {
		t.Errorf("the release's PutObject events of notes/traced.txt = %d, want 1", len(traced))
	}

	plain, err := base64.StdEncoding.DecodeString(ids.UserData)
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(fixture, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, plain) || (filepath.Base(path) != "ids.json" && bytes.Contains(raw, []byte(ids.UserData))) {
			t.Errorf("%s holds the server's user data in the clear", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestNewerDataIsRefused: data from a future release is left alone, with
// a message saying why.
func TestNewerDataIsRefused(t *testing.T) {
	t.Parallel()
	data := copyFixture(t, filepath.Join("testdata", "upgrade", "v0.1.1", "data"))
	path := filepath.Join(data, databaseFile)
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists([]byte("_weistack"))
		if err != nil {
			return err
		}
		value := make([]byte, 16, 18)
		binary.BigEndian.PutUint64(value[0:8], 1)
		binary.BigEndian.PutUint64(value[8:16], 99)
		return meta.Put([]byte("format"), append(value, "99"...))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)

	err = Run(context.Background(), Env{
		Getenv: func(k string) string {
			return map[string]string{"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": data, "WEISTACK_PORT": "0", "WEISTACK_TLS_DIR": t.TempDir()}[k]
		},
		Stdout: io.Discard, Stderr: io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "newer WeiStack") || !strings.Contains(err.Error(), "format 99") {
		t.Fatalf("starting on newer data: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("the newer file was modified")
	}
}

// configHistoryItem is what checkV07Resources reads from
// /_weistack/config/history.
type configHistoryItem struct {
	RecordVersion int    `json:"record_version"`
	CommitSeq     uint64 `json:"commit_seq"`
	ChangeType    string `json:"change_type"`
	Checksum      string `json:"checksum"`
	ExpiresAt     string `json:"expires_at"`
	ID            string `json:"id"`
	GenerationID  string `json:"generation_id"`
	Resource      struct {
		Name string            `json:"name"`
		Tags map[string]string `json:"tags"`
	} `json:"resource"`
}

func configHistory(t *testing.T, inst *instance, query string) []configHistoryItem {
	t.Helper()
	status, body := inst.get(t, "/_weistack/config/history?limit=1000&"+query)
	if status != http.StatusOK {
		t.Fatalf("config history: %d %s", status, body)
	}
	var out struct {
		Items []configHistoryItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out.Items
}

// checkV07Resources reads back Config's recorder and history from v0.7.0:
// the recorder still delivers to its bucket and topic, every history item
// keeps its commit_seq, generation, checksum and expiry, and the next
// capture continues the sequence without a gap (A13, C-031-1).
func checkV07Resources(t *testing.T, inst *instance, p string, ids fixtureIDs) {
	t.Helper()
	status, body := inst.get(t, "/rms/v1/resource-manager/domains/"+ids.Account+"/tracker-config")
	if status != http.StatusOK || !strings.Contains(body, `"bucket_name":"fixture-bucket"`) ||
		!strings.Contains(body, `"agency_name":"rms_tracker_agency"`) || !strings.Contains(body, ids.SMNTopic) {
		t.Fatalf("tracker-config: %d %s", status, body)
	}

	vpc := configHistory(t, inst, "resource_id="+ids.ConfigVPC)
	var changes []string
	for _, h := range vpc {
		changes = append(changes, h.ChangeType)
		if h.CommitSeq == 0 || h.CommitSeq > ids.ConfigCommitSeq || h.GenerationID == "" || h.Checksum == "" || h.ExpiresAt == "" {
			t.Errorf("VPC history item = %+v", h)
		}
	}
	if got := strings.Join(changes, ","); got != "CREATE,UPDATE" || vpc[1].Resource.Name != "fixture-config-vpc-2" ||
		vpc[0].Resource.Tags["fixture"] != "v0.7" {
		t.Errorf("VPC history = %s %+v", got, vpc)
	}
	var kp []string
	for _, h := range configHistory(t, inst, "resource_id="+ids.ConfigKeypair) {
		kp = append(kp, h.ChangeType)
	}
	if got := strings.Join(kp, ","); got != "CREATE,DELETE" {
		t.Errorf("key pair history = %s, want CREATE,DELETE", got)
	}

	// The release's history has no gap.
	all := configHistory(t, inst, "")
	for i, h := range all {
		if h.CommitSeq != uint64(i+1) {
			t.Fatalf("history item %d has commit_seq %d: the release's sequence has a gap", i, h.CommitSeq)
		}
	}
	if len(all) == 0 || all[len(all)-1].CommitSeq < ids.ConfigCommitSeq {
		t.Fatalf("history ends before the release's commit_seq %d", ids.ConfigCommitSeq)
	}

	// A capture with nothing changed records nothing: opening older data,
	// even under a newer record_version, re-baselines quietly (A13).
	capture := func() {
		t.Helper()
		res, err := http.Post("http://"+inst.addr+"/_weistack/config/capture", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	capture()
	if extra := configHistory(t, inst, "after="+strconv.FormatUint(ids.ConfigCommitSeq, 10)); len(extra) != 0 {
		t.Fatalf("a capture after the upgrade recorded changes nobody made: %+v", extra)
	}

	// The next change continues the sequence: a new VPC's creation is the
	// one item after the release's last, with no gap.
	res, err := http.Post("http://"+inst.addr+"/vpc/v1/"+p+"/vpcs", "application/json",
		strings.NewReader(`{"vpc": {"name": "config-after-upgrade", "cidr": "10.71.0.0/16"}}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	capture()
	after := configHistory(t, inst, "after="+strconv.FormatUint(ids.ConfigCommitSeq, 10))
	if len(after) != 1 || after[0].CommitSeq != ids.ConfigCommitSeq+1 ||
		after[0].ChangeType != "CREATE" || after[0].Resource.Name != "config-after-upgrade" {
		t.Fatalf("history after the upgrade = %+v, want only the new VPC's CREATE at commit_seq %d", after, ids.ConfigCommitSeq+1)
	}
}

// checkV07Store reads Config's records from the database itself, after
// the upgraded instance has stopped: the durable format, not only what
// the API shows (C-049-1).
func checkV07Store(t *testing.T, db store.Store, ids fixtureIDs) {
	t.Helper()
	ctx := context.Background()
	version := func(what string, v int) {
		t.Helper()
		if v < 1 || v > recorder.RecordVersion {
			t.Errorf("%s record_version %d, want 1 to %d", what, v, recorder.RecordVersion)
		}
	}
	tr, ok, err := recorder.GetTracker(ctx, db, ids.Account)
	if err != nil || !ok || tr.Channel.OBS == nil || tr.Channel.OBS.BucketName != "fixture-bucket" || tr.Channel.SMN == nil ||
		tr.AgencyName != "rms_tracker_agency" || tr.RetentionPeriodInDays != 30 {
		t.Fatalf("tracker = %+v, %v, %v", tr, ok, err)
	}
	version("tracker", tr.RecordVersion)

	states, err := recorder.ListState(ctx, db, ids.Account)
	if err != nil {
		t.Fatal(err)
	}
	var vpc, kp *recorder.StateRecord
	for i := range states {
		version("state "+states[i].ID, states[i].RecordVersion)
		switch states[i].ID {
		case ids.ConfigVPC:
			vpc = &states[i]
		case ids.ConfigKeypair:
			kp = &states[i]
		}
	}
	if vpc == nil || vpc.State != recorder.StateNormal || vpc.GenerationID == "" || vpc.Checksum == "" ||
		len(vpc.ChecksumFields) == 0 || vpc.RetentionDays != 30 {
		t.Errorf("VPC state = %+v", vpc)
	}
	if kp == nil || kp.State != recorder.StateDeleted || kp.DeletedAt == nil || kp.ExpiresAt == nil {
		t.Errorf("key pair state = %+v", kp)
	}

	tombs, err := recorder.ListTombstones(ctx, db, ids.Account)
	if err != nil || len(tombs) == 0 {
		t.Errorf("tombstones = %+v, %v", tombs, err)
	}
	for _, tb := range tombs {
		version("tombstone", tb.RecordVersion)
	}
	hist, err := recorder.ListHistory(ctx, db, ids.Account)
	if err != nil || len(hist) == 0 {
		t.Fatalf("history = %d items, %v", len(hist), err)
	}
	for _, h := range hist {
		version("history", h.RecordVersion)
		if h.ExpiresAt.IsZero() || h.RetentionDays != 30 {
			t.Errorf("history item %d keeps no retention: %+v", h.CommitSeq, h)
		}
	}
	cursors, err := db.List(ctx, store.Scope{Region: store.Global, ProjectID: ids.Account, Kind: recorder.KindDelivery})
	if err != nil || len(cursors) == 0 {
		t.Errorf("delivery cursors = %d, %v", len(cursors), err)
	}
}
