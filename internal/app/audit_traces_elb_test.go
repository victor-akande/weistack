package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
)

func init() {
	// The SM pair's encryption key is hidden by the certificate traces'
	// own paths, not by the global names. WeiStack refuses SM pairs
	// (501), but the refused request is recorded with its body.
	canaryFlows["elb certificate enc_private_key"] = func(t *testing.T, c *canaryClient) {
		base := "/elb/v3/" + c.project + "/elb/certificates"
		c.mustDo(t, http.MethodPost, base,
			`{"certificate":{"name":"canary-cert","certificate":"x","enc_certificate":"y","enc_private_key":"`+c.canary()+`"}}`,
			http.StatusNotImplemented)
		c.mustDo(t, http.MethodPost, base,
			`{"certificate":{"name":"canary-cert","certificate":"x","enc_private_key":"`+c.canary()+`"}}`,
			http.StatusNotImplemented)
		c.do(t, http.MethodPut, base+"/p1",
			`{"certificate":{"enc_private_key":"`+c.canary()+`"}}`, false, nil)
	}
}

// elbTraceEnv is a WeiStack under -iam=enforce, with its administrator
// and a user who holds no permission.
type elbTraceEnv struct {
	admin, user *canaryClient
}

func newELBTraceEnv(t *testing.T) elbTraceEnv {
	t.Helper()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"] = "enforce", tls
	inst := startInstance(t, vars)
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	admin := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}
	acct, err := loadAccount(config.Config{DataDir: data, Persist: true})
	if err != nil {
		t.Fatal(err)
	}

	var user struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	elbDecode(t, admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-USER/users",
		`{"user":{"name":"elb-nobody","domain_id":"`+acct.ID+`"}}`, http.StatusCreated), &user)
	var key struct {
		Credential struct {
			Access string `json:"access"`
			Secret string `json:"secret"`
		} `json:"credential"`
	}
	elbDecode(t, admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+user.User.ID+`"}}`, http.StatusCreated), &key)
	nobody := &canaryClient{inst: inst, project: backupProject, observed: map[string]bool{},
		creds: identity.Credentials{AccessKey: key.Credential.Access, SecretKey: key.Credential.Secret}}
	return elbTraceEnv{admin: admin, user: nobody}
}

func elbDecode(t *testing.T, body string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
}

// event returns the newest event of operation, read through the admin
// API.
func (e elbTraceEnv) event(t *testing.T, operation string) audit.Event {
	t.Helper()
	var page struct {
		Events []audit.Event `json:"events"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodGet, "/_weistack/audit?limit=1&operation="+url.QueryEscape(operation), "", http.StatusOK), &page)
	if len(page.Events) != 1 {
		t.Fatalf("no event of %s", operation)
	}
	return page.Events[0]
}

// expect checks the newest event of operation against the catalogue's
// trace for it, the resource and the outcome.
func (e elbTraceEnv) expect(t *testing.T, operation, resourceID string, status int, outcome string) audit.Event {
	t.Helper()
	ev := e.event(t, operation)
	tr := actions.MustTrace("elb", operation)
	if ev.Op.TraceName != tr.Name || ev.Op.ResourceType != tr.Resource || ev.Op.ResourceID != resourceID ||
		ev.Op.Derived != (tr.Source == actions.Derived) || ev.Op.ReadOnly != tr.ReadOnly {
		t.Errorf("%s: op = %+v, want trace %q, resource %q %q", operation, ev.Op, tr.Name, tr.Resource, resourceID)
	}
	if ev.Result.Status != status || ev.Decision.Outcome != outcome {
		t.Errorf("%s: status %d, outcome %q; want %d, %q", operation, ev.Result.Status, ev.Decision.Outcome, status, outcome)
	}
	return ev
}

// TestAuditTracesELB: a load balancer's create, update and delete, an
// IP group's, and requests refused to a user without permission, each
// record the trace CTS shows, with the resource acted on.
func TestAuditTracesELB(t *testing.T) {
	t.Parallel()
	e := newELBTraceEnv(t)
	p := backupProject
	elb := "/elb/v3/" + p + "/elb"

	var vpc struct {
		VPC struct {
			ID string `json:"id"`
		} `json:"vpc"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, "/vpc/v1/"+p+"/vpcs",
		`{"vpc":{"name":"elb-trace","cidr":"10.0.0.0/16"}}`, http.StatusOK), &vpc)
	var subnet struct {
		Subnet struct {
			NeutronSubnetID string `json:"neutron_subnet_id"`
		} `json:"subnet"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, "/vpc/v1/"+p+"/subnets",
		`{"subnet":{"name":"elb-trace","cidr":"10.0.1.0/24","gateway_ip":"10.0.1.1","vpc_id":"`+vpc.VPC.ID+`"}}`, http.StatusOK), &subnet)

	var azs struct {
		AvailabilityZones [][]struct {
			Code string `json:"code"`
		} `json:"availability_zones"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodGet, elb+"/availability-zones", "", http.StatusOK), &azs)
	if len(azs.AvailabilityZones) == 0 || len(azs.AvailabilityZones[0]) == 0 {
		t.Fatal("no availability zone")
	}
	var flavors struct {
		Flavors []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"flavors"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodGet, elb+"/flavors", "", http.StatusOK), &flavors)
	l4 := ""
	for _, f := range flavors.Flavors {
		if f.Type == "L4" {
			l4 = f.ID
			break
		}
	}

	// A load balancer.
	var lb struct {
		Loadbalancer struct {
			ID string `json:"id"`
		} `json:"loadbalancer"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, elb+"/loadbalancers",
		`{"loadbalancer":{"name":"traced","vip_subnet_cidr_id":"`+subnet.Subnet.NeutronSubnetID+
			`","l4_flavor_id":"`+l4+`","availability_zone_list":["`+azs.AvailabilityZones[0][0].Code+`"]}}`, http.StatusCreated), &lb)
	id := lb.Loadbalancer.ID
	if ev := e.expect(t, "CreateLoadBalancer", id, http.StatusCreated, audit.OutcomeAllowed); ev.Op.ResourceName != "traced" {
		t.Errorf("CreateLoadBalancer: resource name %q", ev.Op.ResourceName)
	}
	e.admin.mustDo(t, http.MethodPut, elb+"/loadbalancers/"+id, `{"loadbalancer":{"name":"traced-2"}}`, http.StatusOK)
	e.expect(t, "UpdateLoadBalancer", id, http.StatusOK, audit.OutcomeAllowed)

	// Refused: the resource is the one in the path, or none for a create.
	if status, body := e.user.do(t, http.MethodDelete, elb+"/loadbalancers/"+id, "", false, nil); status != http.StatusForbidden {
		t.Fatalf("delete as a user without permission = %d %s", status, body)
	}
	e.expect(t, "DeleteLoadBalancer", id, http.StatusForbidden, audit.OutcomeDenied)
	if status, body := e.user.do(t, http.MethodPost, elb+"/loadbalancers", `{"loadbalancer":{"name":"refused"}}`, false, nil); status != http.StatusForbidden {
		t.Fatalf("create as a user without permission = %d %s", status, body)
	}
	e.expect(t, "CreateLoadBalancer", "", http.StatusForbidden, audit.OutcomeDenied)

	e.admin.mustDo(t, http.MethodDelete, elb+"/loadbalancers/"+id, "", http.StatusNoContent)
	e.expect(t, "DeleteLoadBalancer", id, http.StatusNoContent, audit.OutcomeAllowed)

	// An IP group, whose traces Huawei does not list (Derived).
	var ipg struct {
		IPGroup struct {
			ID string `json:"id"`
		} `json:"ipgroup"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, elb+"/ipgroups",
		`{"ipgroup":{"name":"traced-ips","ip_list":[{"ip":"192.168.0.1"}]}}`, http.StatusCreated), &ipg)
	gid := ipg.IPGroup.ID
	e.expect(t, "CreateIpGroup", gid, http.StatusCreated, audit.OutcomeAllowed)
	e.admin.mustDo(t, http.MethodPut, elb+"/ipgroups/"+gid, `{"ipgroup":{"name":"traced-ips-2"}}`, http.StatusOK)
	e.expect(t, "UpdateIpGroup", gid, http.StatusOK, audit.OutcomeAllowed)
	if status, body := e.user.do(t, http.MethodPut, elb+"/ipgroups/"+gid, `{"ipgroup":{"name":"refused"}}`, false, nil); status != http.StatusForbidden {
		t.Fatalf("update as a user without permission = %d %s", status, body)
	}
	e.expect(t, "UpdateIpGroup", gid, http.StatusForbidden, audit.OutcomeDenied)
	e.admin.mustDo(t, http.MethodDelete, elb+"/ipgroups/"+gid, "", http.StatusNoContent)
	e.expect(t, "DeleteIpGroup", gid, http.StatusNoContent, audit.OutcomeAllowed)

	// A member: its pool is in the path, the member's ID is learnt on
	// create.
	var pool struct {
		Pool struct {
			ID string `json:"id"`
		} `json:"pool"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, elb+"/pools",
		`{"pool":{"name":"traced-pool","protocol":"TCP","lb_algorithm":"ROUND_ROBIN","type":"instance","vpc_id":"`+vpc.VPC.ID+`"}}`, http.StatusCreated), &pool)
	e.expect(t, "CreatePool", pool.Pool.ID, http.StatusCreated, audit.OutcomeAllowed)
	var mem struct {
		Member struct {
			ID string `json:"id"`
		} `json:"member"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, elb+"/pools/"+pool.Pool.ID+"/members",
		`{"member":{"address":"10.0.1.10","protocol_port":80,"subnet_cidr_id":"`+subnet.Subnet.NeutronSubnetID+`"}}`, http.StatusCreated), &mem)
	e.expect(t, "CreateMember", mem.Member.ID, http.StatusCreated, audit.OutcomeAllowed)
	e.admin.mustDo(t, http.MethodDelete, elb+"/pools/"+pool.Pool.ID+"/members/"+mem.Member.ID, "", http.StatusNoContent)
	e.expect(t, "DeleteMember", mem.Member.ID, http.StatusNoContent, audit.OutcomeAllowed)
}

// TestAuditTracesELBCertificateKeys: a certificate's trace keeps the
// public certificate and hides the private key.
func TestAuditTracesELBCertificateKeys(t *testing.T) {
	t.Parallel()
	e := newELBTraceEnv(t)
	certPEM, keyPEM := elbSelfSignedPEM(t)
	body, err := json.Marshal(map[string]any{"certificate": map[string]any{
		"name": "traced-cert", "certificate": certPEM, "private_key": keyPEM,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var cert struct {
		Certificate struct {
			ID string `json:"id"`
		} `json:"certificate"`
	}
	elbDecode(t, e.admin.mustDo(t, http.MethodPost, "/elb/v3/"+backupProject+"/elb/certificates", string(body), http.StatusCreated), &cert)
	ev := e.expect(t, "CreateCertificate", cert.Certificate.ID, http.StatusCreated, audit.OutcomeAllowed)
	var req struct {
		Certificate struct {
			Certificate string `json:"certificate"`
			PrivateKey  string `json:"private_key"`
		} `json:"certificate"`
	}
	elbDecode(t, ev.Request, &req)
	if req.Certificate.Certificate != certPEM || req.Certificate.PrivateKey != audit.HiddenValue {
		t.Errorf("recorded request = %s", ev.Request)
	}
}

// elbSelfSignedPEM returns a self-signed server certificate and its key.
func elbSelfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	return elbCertificatePEM(t, false)
}

// elbCertificatePEM is elbSelfSignedPEM, for a CA certificate with ca.
func elbCertificatePEM(t *testing.T, ca bool) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "traced.example.com"},
		DNSNames:     []string{"traced.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         ca, BasicConstraintsValid: ca,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
