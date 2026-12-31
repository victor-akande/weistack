package app

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

const serversPath = "/ecs/v1/" + approvalProject + "/cloudservers"

func deleteBody(server, more string) string {
	return `{"servers":[{"id":"` + server + `"}]` + more + `}`
}

// attachDisk makes a disk and starts attaching it.
func (e approvalEnv) attachDisk(t *testing.T, server, disk string) {
	t.Helper()
	e.must(t, http.StatusOK, http.MethodPost, serversPath+"/"+server+"/attachvolume", `{"volumeAttachment":{"volumeId":"`+disk+`"}}`)
}

func (e approvalEnv) all(t *testing.T, typ inventory.Type) (ids []string) {
	t.Helper()
	for _, r := range e.resources(t) {
		if r.Type == typ {
			ids = append(ids, r.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// newDisk makes one beside those that are there.
func (e approvalEnv) newDisk(t *testing.T) string {
	t.Helper()
	before := e.all(t, inventory.EVSVolumes)
	e.must(t, http.StatusAccepted, http.MethodPost, "/evs/v2.1/"+approvalProject+"/cloudvolumes", diskBody+`}`)
	e.finish(t)
	for _, id := range e.all(t, inventory.EVSVolumes) {
		if !slices.Contains(before, id) {
			return id
		}
	}
	t.Fatal("no new disk")
	return ""
}

// serverDelete is a server with a system disk, a data disk, an EIP, and
// another EIP and disk on their way.
var serverDelete = laterEffect{
	action: "ecs:cloudServers:deleteServers",
	prepare: func(t *testing.T, e approvalEnv) laterCall {
		server, port := e.serverWithPort(t)
		system := e.only(t, inventory.EVSVolumes)
		data, coming := e.newDisk(t), e.newDisk(t)
		e.attachDisk(t, server, data)
		e.finish(t)
		eip, _ := e.eip(t)
		// what a person did not see is still there, on nothing
		free := func(typ inventory.Type, id string) func(*testing.T, approvalEnv) {
			return func(t *testing.T, e approvalEnv) {
				r, ok := e.resources(t)[typ.String()+" "+id]
				if !ok || attached(r) != "" {
					t.Errorf("%s %s is there: %v, attached to %q", typ, id, ok, attached(r))
				}
				if left := e.all(t, inventory.ECSServers); len(left) != 0 {
					t.Errorf("the server is still there: %v", left)
				}
			}
		}
		snapshot := func(disk string) laterChange {
			return laterChange{
				do: func(t *testing.T, e approvalEnv) {
					e.must(t, http.StatusAccepted, http.MethodPost, evsPath+"/cloudsnapshots", `{"snapshot":{"name":"s","volume_id":"`+disk+`","force":true}}`)
				},
				spared: func(t *testing.T, e approvalEnv) {
					free(inventory.EVSVolumes, disk)(t, e)
					e.only(t, inventory.EVSSnapshots)
				},
			}
		}
		return laterCall{method: http.MethodPost, path: serversPath + "/delete", body: deleteBody(server, `,"delete_publicip":true`), changes: map[string]laterChange{
			"delete_on_termination is switched on": {
				do: func(t *testing.T, e approvalEnv) {
					e.must(t, http.StatusOK, http.MethodPut, serversPath+"/"+server+"/block_device/"+data, `{"block_device":{"delete_on_termination":true}}`)
				},
				spared: free(inventory.EVSVolumes, data),
			},
			"a running attach is over": {
				body:   deleteBody(server, `,"delete_volume":true`),
				begin:  func(t *testing.T, e approvalEnv) { e.attachDisk(t, server, coming) },
				do:     func(t *testing.T, e approvalEnv) { e.finish(t) },
				spared: free(inventory.EVSVolumes, coming),
			},
			"an EIP is bound": {
				do: func(t *testing.T, e approvalEnv) {
					e.must(t, http.StatusOK, http.MethodPut, eipsPath+"/"+eip, `{"publicip":{"port_id":"`+port+`"}}`)
				},
				spared: free(inventory.EIPPublicIPs, eip),
			},
			"a snapshot is taken": snapshot(system),
		}}
	},
}

// volumeDelete is a disk with a snapshot. A disk that is being deleted
// takes no other.
var volumeDelete = laterEffect{
	action: "evs:volumes:delete",
	prepare: func(t *testing.T, e approvalEnv) laterCall {
		disk := e.disk(t)
		e.snapshot(t, disk)
		return laterCall{method: http.MethodDelete, path: evsPath + "/cloudvolumes/" + disk, changes: map[string]laterChange{
			"a snapshot is taken": {
				do: func(_ *testing.T, e approvalEnv) {
					_, _ = e.do(e.admin, http.MethodPost, evsPath+"/cloudsnapshots", `{"snapshot":{"name":"new","volume_id":"`+disk+`","force":true}}`)
				},
				spared: func(t *testing.T, e approvalEnv) {
					if got := append(e.all(t, inventory.EVSSnapshots), e.all(t, inventory.EVSVolumes)...); len(got) != 0 {
						t.Errorf("the disk or a snapshot is still there: %v", got)
					}
				},
			},
		}}
	},
}

// A rule on disks holds back the delete of a server, which destroys them.
func TestDeletingAServerNeedsTheVolumeRule(t *testing.T) {
	t.Parallel()
	const path = serversPath + "/delete"
	for name, more := range map[string]string{"with delete_volume": `,"delete_volume":true`, "without": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			server, _ := e.serverWithPort(t)
			system := e.only(t, inventory.EVSVolumes)
			snapshot := e.snapshot(t, system)
			data, late := e.newDisk(t), e.newDisk(t)
			e.attachDisk(t, server, data)
			e.finish(t)
			e.rules.use(t, `{"id":"disks","actions":["evs:volumes:delete"]}`)
			body := deleteBody(server, more)

			asked := e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
			want := []string{server, system, snapshot}
			if more != "" {
				want = append(want, data)
			}
			sees := func(want []string) {
				t.Helper()
				var got []string
				for _, x := range e.waiting(t) {
					got = append(got, x.ID)
					if disk := x.Action == "evs:volumes:delete"; disk != slices.Equal(x.Rules, []string{"disks"}) {
						t.Errorf("%s of %s is there for the rules %v", x.Action, x.ID, x.Rules)
					}
				}
				slices.Sort(got)
				if want = slices.Sorted(slices.Values(want)); !slices.Equal(got, want) {
					t.Errorf("a person sees %v, want %v", got, want)
				}
			}
			sees(want)
			e.approve(t, asked)

			// A disk attached since counts if the delete takes it.
			e.attachDisk(t, server, late)
			e.finish(t)
			if more != "" {
				asked = e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
				sees(append(want, late))
				e.approve(t, asked)
			}
			if code, out := e.call(http.MethodPost, path, body); code != http.StatusOK {
				t.Fatalf("approved: %d %s", code, out)
			}
			e.finish(t)
			left := []string{data, late}
			if more != "" {
				left = nil
			}
			slices.Sort(left)
			if got := e.all(t, inventory.EVSVolumes); !slices.Equal(got, left) {
				t.Errorf("the disks %v are left, want %v", got, left)
			}
		})
	}
	t.Run("a rule on one disk", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		vpc, subnet := e.network(t)
		first := e.server(t, vpc, subnet)
		disk := e.only(t, inventory.EVSVolumes)
		second := e.server(t, vpc, subnet)
		e.rules.use(t, `{"id":"r","actions":["evs:volumes:delete"],"resources":["evs:*:*:volume:`+disk+`"]}`)
		e.refused(t, approval.CodeNeeded, http.MethodPost, path, deleteBody(first, ""))
		if code, out := e.call(http.MethodPost, path, deleteBody(second, "")); code != http.StatusOK {
			t.Errorf("a server with another disk: %d %s", code, out)
		}
	})
}

// A disk that two servers share goes when one call deletes both.
func TestSharedDiskIsListed(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	vpc, subnet := e.network(t)
	first, second := e.server(t, vpc, subnet), e.server(t, vpc, subnet)
	before := e.all(t, inventory.EVSVolumes)
	e.must(t, http.StatusAccepted, http.MethodPost, "/evs/v2.1/"+approvalProject+"/cloudvolumes", strings.Replace(diskBody, `"size":10`, `"size":10,"multiattach":true`, 1)+`}`)
	e.finish(t)
	var shared string
	for _, id := range e.all(t, inventory.EVSVolumes) {
		if !slices.Contains(before, id) {
			shared = id
		}
	}
	for _, server := range []string{first, second} {
		e.attachDisk(t, server, shared)
		e.finish(t)
	}
	e.rules.use(t, `{"id":"r","actions":["ecs:cloudServers:deleteServers"]}`)
	both := `{"servers":[{"id":"` + first + `"},{"id":"` + second + `"}],"delete_volume":true}`
	e.approve(t, e.refused(t, approval.CodeNeeded, http.MethodPost, serversPath+"/delete", both))
	if code, out := e.call(http.MethodPost, serversPath+"/delete", both); code != http.StatusOK {
		t.Fatalf("approved: %d %s", code, out)
	}
	e.finish(t)
	if left := e.all(t, inventory.EVSVolumes); len(left) != 0 {
		t.Errorf("the disks %v are left", left)
	}
}

// A disk that is made on a server is attached to it, wherever the body
// says so.
func TestCreatingAnAttachedVolumeNeedsTheAttachRule(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	server, _ := e.serverWithPort(t)
	const path = "/evs/v2.1/" + approvalProject + "/cloudvolumes"
	e.rules.use(t, `{"id":"r","actions":["ecs:cloudServers:attach"],"resources":["ecs:*:*:instance:`+server+`"]}`)
	body := diskBody + `,"SERVER\u005fid":"` + server + `"}`
	asked := e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
	if got := e.waiting(t); len(got) != 2 || got[1].ID != server || got[1].Effect != approval.EffectAttached {
		t.Errorf("a person sees %+v", got)
	}
	e.approve(t, asked)
	if code, out := e.call(http.MethodPost, path, body); code != http.StatusAccepted {
		t.Fatalf("approved: %d %s", code, out)
	}
	if code, out := e.call(http.MethodPost, path, diskBody+`}`); code != http.StatusAccepted {
		t.Errorf("a disk on no server: %d %s", code, out)
	}
	// The name is where nobody has read.
	e.refused(t, approval.CodeUnavailable, http.MethodPost, path, diskBody+","+strings.Repeat(" ", audit.MaxBodyBytes)+`"server_id":"`+server+`"}`)
}

// A person is told of the key that an encrypted disk's create makes, and
// only then. While it waits, or once it is approved and another call has
// made the key, it makes none.
func TestCreatingAnEncryptedVolumeShowsItsKey(t *testing.T) {
	t.Parallel()
	const path = "/evs/v2.1/" + approvalProject + "/cloudvolumes"
	body := strings.Replace(diskBody, `"size":10`, `"size":10,"metadata":{"__system__encrypted":"1"}`, 1) + `}`
	made := func(t *testing.T, e approvalEnv) (names []string) {
		t.Helper()
		for _, x := range e.waiting(t) {
			if x.Effect == approval.EffectCreated {
				names = append(names, x.Name)
			}
		}
		return names
	}
	keys := func(t *testing.T, e approvalEnv, want int) {
		t.Helper()
		if got := e.all(t, inventory.KMSKeys); len(got) != want {
			t.Fatalf("%d keys, want %d", len(got), want)
		}
	}
	e := newApprovalEnv(t, `{"id":"r","actions":["evs:volumes:create"]}`)
	asked := e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
	if got := made(t, e); len(got) != 1 || !strings.Contains(got[0], "KMS key evs/default") {
		t.Errorf("a person is told that it makes %q", got)
	}
	keys(t, e, 0)
	e.approve(t, asked)

	e.rules.use(t, "")
	e.must(t, http.StatusAccepted, http.MethodPost, path, body)
	keys(t, e, 1)

	e.rules.use(t, `{"id":"r","actions":["evs:volumes:create"]}`)
	asked = e.refused(t, approval.CodeNeeded, http.MethodPost, path, body)
	if got := made(t, e); len(got) != 0 {
		t.Errorf("the key is there, and a person is told that it makes %q", got)
	}
	e.approve(t, asked)
	e.must(t, http.StatusAccepted, http.MethodPost, path, body)
	keys(t, e, 1)
}

// What a person is shown is what the handler finds: with that one answer
// the same call works.
func TestApprovedCallsWork(t *testing.T) {
	t.Parallel()
	listers := newApprovalEnv(t, "").listers
	eachAlongCase(t, func(t *testing.T, c alongCase) {
		if listers[c.checked] == nil {
			t.Skip("nothing lists it yet")
		}
		for _, on := range append([]string{c.checked}, c.on...) {
			e := newApprovalEnv(t, "")
			method, path, body, _ := c.prepare(t, e)
			e.finish(t)
			e.rules.use(t, `{"id":"r","actions":["`+on+`"]}`)
			code, out := e.call(method, path, body)
			if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
				t.Fatalf("a rule on %s: %d %s, want it to wait", on, code, out)
			}
			e.approve(t, out)
			if code, out := e.call(method, path, body); code/100 != 2 {
				t.Errorf("a rule on %s, approved: %d %s", on, code, out)
			}
		}
	})
}

// A bandwidth that others use too stays when an EIP goes.
func TestSharedBandwidthStays(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	id, _ := e.eip(t)
	shared := e.sharedBandwidth(t)
	e.must(t, http.StatusOK, http.MethodPost, sharedPath+"/"+shared+"/insert", `{"bandwidth":{"publicip_info":[{"publicip_id":"`+id+`"}]}}`)
	e.rules.use(t, `{"id":"r","actions":["eip:bandwidths:delete"]}`)
	if code, out := e.call(http.MethodDelete, eipsPath+"/"+id, ""); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, out)
	}
	if got := e.only(t, inventory.EIPBandwidths); got != shared {
		t.Errorf("the bandwidth %s is left, want %s", got, shared)
	}
}

// Creating a server with an EIP that exists attaches the EIP, and does not
// count as an update of it.
func TestServerCreateIsNoUpdateOfItsEIP(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	vpc, subnet := e.network(t)
	id, _ := e.eip(t)
	e.rules.use(t, `{"id":"r","actions":["eip:publicIps:update"]}`)
	if code, out := e.call(http.MethodPost, serversPath, serverBody(vpc, subnet, `,"publicip":{"id":"`+id+`"}`)); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	e.finish(t)
	if attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+id]) == "" {
		t.Error("the EIP is not on the server")
	}
}

// An update of an EIP that does neither is not held back.
func TestRenamingAnEIPIsNotAttachingIt(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, `{"id":"r","actions":["eip:publicIps:associateInstance","eip:publicIps:disassociateInstance"]}`)
	id, _ := e.eip(t)
	for _, base := range []string{eipsPath, eipsPath3} {
		if code, out := e.call(http.MethodPut, base+"/"+id, `{"publicip":{"alias":"a"}}`); code != http.StatusOK {
			t.Errorf("%s: %d %s", base, code, out)
		}
	}
	if code, out := e.call(http.MethodPost, eipsPath, `{"publicip":{"type":"5_bgp","port_id":""},"bandwidth":{"name":"b","size":1,"share_type":"PER"}}`); code != http.StatusOK {
		t.Errorf("a new EIP on nothing: %d %s", code, out)
	}
}

// A user's keys are listed one by one, and one made since needs a new
// answer. A user who deletes themselves is held like any other.
func TestAccessKeysGoWithTheirUser(t *testing.T) {
	t.Parallel()
	const keys = "/iam/v3.0/OS-CREDENTIAL/credentials"
	for _, v := range []struct{ action, on, path string }{
		{"iam:users:delete", "iam::deleteAccessKey", "/iam/v3/users/"},
		{"iam:users:deleteUserV5", "iam:credentials:deleteCredentialV5", "/iam/v5/users/"},
	} {
		t.Run(v.action, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			user, _ := e.userWithKey(t)
			more := func() string {
				return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, keys, `{"credential":{"user_id":"`+user+`"}}`), "credential", "access")
			}
			second := more()
			e.rules.use(t, `{"id":"r","actions":["`+v.on+`"]}`)
			shown := func(n int, id string) {
				t.Helper()
				var got []string
				for _, x := range e.waiting(t) {
					if x.Action == v.on && x.Effect == approval.EffectDeleted && x.Name == x.ID && len(x.Rules) == 1 {
						got = append(got, x.ID)
					}
				}
				if len(got) != n || !slices.Contains(got, id) {
					t.Errorf("a person sees the keys %v, want %d with %s", got, n, id)
				}
			}
			asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, v.path+user, "")
			shown(2, second)
			e.approve(t, asked)
			e.must(t, http.StatusNoContent, http.MethodDelete, keys+"/"+second, "")
			third := more()
			asked = e.refused(t, approval.CodeNeeded, http.MethodDelete, v.path+user, "")
			shown(2, third)
			e.approve(t, asked)
			if code, out := e.call(http.MethodDelete, v.path+user, ""); code != http.StatusNoContent {
				t.Fatalf("approved: %d %s", code, out)
			}

			var ann string
			for _, r := range e.resources(t) {
				if r.Type == inventory.IAMUsers && r.Name == "ann" {
					ann = r.ID
				}
			}
			e.refused(t, approval.CodeNeeded, http.MethodDelete, v.path+ann, "")
			shown(1, e.user.AccessKey)
		})
	}
}

// The actions that a first set of rules names can each be approved, and the
// same call then works.
func TestEveryStarterActionCanBeApproved(t *testing.T) {
	t.Parallel()
	const p = approvalProject
	const classic, v5 = "/iam/v3.0/OS-AGENCY/agencies", "/iam/v5/agencies"
	trust := func(e approvalEnv, effect string) string {
		return `{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"` + effect + `\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"IAM\":[\"iam::` + e.account.ID + `:user:ann\"]}}]}`
	}
	agency := func(t *testing.T, e approvalEnv) string {
		return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v5, `{"agency_name":"ops","trust_policy":"`+trust(e, "Allow")+`"}`), "agency", "agency_id")
	}
	classicAgency := func(t *testing.T, e approvalEnv) string {
		return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, classic,
			`{"agency":{"name":"ops","domain_id":"`+e.account.ID+`","trust_domain_id":"`+e.account.ID+`"}}`), "agency", "id")
	}
	type call struct{ method, path, body string }
	for action, prepare := range map[string]func(*testing.T, approvalEnv) call{
		"ecs:cloudServers:deleteServers": func(t *testing.T, e approvalEnv) call {
			server, _ := e.serverWithPort(t)
			return call{http.MethodPost, serversPath + "/delete", deleteBody(server, "")}
		},
		"rds:instance:deleteInstance": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodDelete, "/rds/v3/" + p + "/instances/" + e.database(t), ""}
		},
		"rds:backup:delete": func(t *testing.T, e approvalEnv) call {
			id := jsonField(t, e.must(t, http.StatusAccepted, http.MethodPost, "/rds/v3/"+p+"/backups", `{"instance_id":"`+e.database(t)+`","name":"nightly"}`), "backup", "id")
			e.finish(t)
			return call{http.MethodDelete, "/rds/v3/" + p + "/backups/" + id, ""}
		},
		"obs:bucket:deleteBucket": func(t *testing.T, e approvalEnv) call {
			e.mustOBS(t, http.MethodPut, "/orders", "")
			return call{http.MethodDelete, "/obs/orders", ""}
		},
		"evs:volumes:delete": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodDelete, evsPath + "/cloudvolumes/" + e.disk(t), ""}
		},
		"evs:snapshots:delete": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodDelete, evsPath + "/cloudsnapshots/" + e.snapshot(t, e.disk(t)), ""}
		},
		"iam:agencies:delete": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodDelete, classic + "/" + classicAgency(t, e), ""}
		},
		"iam:agencies:deleteV5": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodDelete, v5 + "/" + agency(t, e), ""}
		},
		"iam:users:delete": func(t *testing.T, e approvalEnv) call {
			user, _ := e.userWithKey(t)
			return call{http.MethodDelete, "/iam/v3/users/" + user, ""}
		},
		"iam:users:deleteUserV5": func(t *testing.T, e approvalEnv) call {
			user, _ := e.userWithKey(t)
			return call{http.MethodDelete, "/iam/v5/users/" + user, ""}
		},
		"kms:cmk:scheduleKeyDeletion": func(t *testing.T, e approvalEnv) call {
			const kms = "/kms/v1.0/" + p + "/kms/"
			id := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, kms+"create-key", `{"key_alias":"team"}`), "key_info", "key_id")
			return call{http.MethodPost, kms + "schedule-key-deletion", `{"key_id":"` + id + `","pending_days":"7"}`}
		},
		"csms:secret:delete": func(t *testing.T, e approvalEnv) call {
			e.must(t, http.StatusOK, http.MethodPost, "/kms/v1/"+p+"/secrets", `{"name":"db","secret_string":"x"}`)
			return call{http.MethodDelete, "/kms/v1/" + p + "/secrets/db", ""}
		},
		"iam:agencies:update": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodPut, classic + "/" + classicAgency(t, e), `{"agency":{"description":"new"}}`}
		},
		"iam:agencies:updateV5": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodPut, v5 + "/" + agency(t, e), `{"description":"new"}`}
		},
		"iam:agencies:updateTrustPolicyV5": func(t *testing.T, e approvalEnv) call {
			return call{http.MethodPut, v5 + "/" + agency(t, e) + "/trust-policy", `{"trust_policy":"` + trust(e, "Deny") + `"}`}
		},
	} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			c := prepare(t, e)
			e.rules.use(t, `{"id":"r","actions":["`+action+`"]}`)
			code, out := e.call(c.method, c.path, c.body)
			if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
				t.Fatalf("%s %s = %d %s, want it to wait", c.method, c.path, code, out)
			}
			e.approve(t, out)
			if code, out := e.call(c.method, c.path, c.body); code/100 != 2 {
				t.Fatalf("approved: %d %s", code, out)
			}
		})
	}
}

// A handler works out again what goes along, under its lock, as it can be
// more than the check saw. Here the check sees nothing at all: the handler
// alone holds the call back, before it writes anything.
func TestHandlersConfirmWhatGoesAlong(t *testing.T) {
	t.Parallel()
	listers := newApprovalEnv(t, "").listers
	eachAlongCase(t, func(t *testing.T, c alongCase) {
		if listers[c.checked] == nil {
			t.Skip("nothing lists it yet")
		}
		none := func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
			return approval.Nothing(x), nil
		}
		e := newApprovalEnvWith(t, "", envOptions{plant: map[string]approval.Lister{c.checked: none}})
		method, path, body, hidden := c.prepare(t, e)
		e.finish(t)
		before := e.resources(t)
		for _, on := range c.on {
			e.rules.use(t, `{"id":"r","actions":["`+on+`"]}`)
			if code, out := e.call(method, path, body); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
				t.Fatalf("a rule on %s: %d %s, want it to wait", on, code, out)
			}
			e.finish(t)
			if what, _ := changes(before, e.resources(t)); len(what) != 0 || hidden != nil && !hidden() {
				t.Fatalf("a rule on %s: the call was held back, and still: %v", on, what)
			}
		}
	})
}
