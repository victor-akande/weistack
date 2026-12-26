package server

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// targetKind says how a URN names a resource of the inventory.
type targetKind struct {
	Type inventory.Type
	// ByName is set where the URN holds the resource's name and not its
	// ID. An IAM name has its path before it.
	ByName bool
	// In is set where the URN's path is the ID of what holds the
	// resource, "/", and the resource's ID.
	In inventory.Type
}

// targetKinds are the URNs' service:type pairs that the inventory holds.
// TestEveryTargetKindIsDecided fails on one that is neither here nor in
// noTargetKinds.
var targetKinds = map[string]targetKind{
	"csms:secretName":       {Type: inventory.CSMSSecrets, ByName: true},
	"ecs:instance":          {Type: inventory.ECSServers},
	"eip:bandwidth":         {Type: inventory.EIPBandwidths},
	"eip:publicip":          {Type: inventory.EIPPublicIPs},
	"vpc:bandwidth":         {Type: inventory.EIPBandwidths}, // as EIP's URNs have it
	"vpc:publicip":          {Type: inventory.EIPPublicIPs},
	"elb:certificate":       {Type: inventory.ELBCertificates},
	"elb:healthmonitor":     {Type: inventory.ELBHealthMonitors},
	"elb:ipgroup":           {Type: inventory.ELBIPGroups},
	"elb:l7policy":          {Type: inventory.ELBL7Policies},
	"elb:listener":          {Type: inventory.ELBListeners},
	"elb:loadbalancer":      {Type: inventory.ELBLoadBalancers},
	"elb:member":            {Type: inventory.ELBMembers, In: inventory.ELBPools},
	"elb:pool":              {Type: inventory.ELBPools},
	"elb:securityPolicy":    {Type: inventory.ELBSecurityPolicies},
	"evs:snapshot":          {Type: inventory.EVSSnapshots},
	"evs:volume":            {Type: inventory.EVSVolumes},
	"iam:agency":            {Type: inventory.IAMAgencies, ByName: true},
	"iam:group":             {Type: inventory.IAMGroups, ByName: true},
	"iam:policy":            {Type: inventory.IAMPolicies, ByName: true},
	"iam:user":              {Type: inventory.IAMUsers, ByName: true},
	"ims:image":             {Type: inventory.IMSImages},
	"kms:KeyId":             {Type: inventory.KMSKeys},
	"kps:SSHKeyPair":        {Type: inventory.KPSKeypairs},
	"ecs:keypair":           {Type: inventory.KPSKeypairs},
	"nat:dnatRule":          {Type: inventory.NATDNATRules},
	"nat:gateway":           {Type: inventory.NATGateways},
	"nat:privateDnatRule":   {Type: inventory.NATPrivateDNATRules},
	"nat:privateGateway":    {Type: inventory.NATPrivateGateways},
	"nat:privateSnatRule":   {Type: inventory.NATPrivateSNATRules},
	"nat:privateTransitIp":  {Type: inventory.NATTransitIPs},
	"nat:snatRule":          {Type: inventory.NATSNATRules},
	"nat:transitSubnet":     {Type: inventory.NATTransitSubnets},
	"obs:bucket":            {Type: inventory.OBSBuckets},
	"rds:instance":          {Type: inventory.RDSInstances},
	"smn:topic":             {Type: inventory.SMNTopics},
	"vpc:securityGroup":     {Type: inventory.VPCSecurityGroups},
	"vpc:securityGroupRule": {Type: inventory.VPCSecurityGroupRules},
	"vpc:subnet":            {Type: inventory.VPCSubnets},
	"vpc:vpc":               {Type: inventory.VPCs},
	"cts:notification":      {Type: inventory.CTSNotifications},
	"cts:tracker":           {Type: inventory.CTSTrackers},
	"sts:agency":            {Type: inventory.IAMAgencies, ByName: true},
}

// noTargetKinds are not in the inventory. Each says why its URN can never
// come to name another resource: only then can a call on it be approved,
// and the person sees the URN alone. An empty reason refuses it.
var noTargetKinds = map[string]string{
	"elb:availabilityZone": "fixed", "elb:flavor": "fixed", "elb:l7rule": "random ID", "eps:enterpriseProject": "random ID",
	"smn:template": "random ID", "vpc:port": "random ID",
	"smn:application": "", "smn:subscription_user": "", // no route serves them
	"obs:object": "", // see listed
}

// What the body of a request that makes something can refer to.
const (
	namesNothing = "it names no other resource"
	namesByID    = "it names other resources by IDs that are never given twice"
)

// creates are the actions that make something new. Their target does not
// exist yet, so there is nothing to pin. Each says what else its request
// can name. One that names a resource by a name, an alias or an address
// (a server's key_name, a tracker's bucket) does not belong here: that
// could come to mean another one before the approval is used.
var creates = map[string]string{
	"csms:secret:create": namesByID,

	"eip:bandwidths:create": namesNothing,
	"eip:publicIps:create":  namesByID,

	"elb:certificates:create":      namesNothing,
	"elb:healthmonitors:create":    namesByID,
	"elb:ipgroups:create":          namesNothing,
	"elb:l7policies:create":        namesByID,
	"elb:l7rules:create":           namesByID,
	"elb:listeners:create":         namesByID,
	"elb:loadbalancers:create":     namesByID,
	"elb:members:create":           "its address is kept as an address",
	"elb:pools:create":             namesByID,
	"elb:security-policies:create": namesNothing,

	"evs:snapshots:create": namesByID,
	"evs:volumes:create":   namesByID,

	"iam::createAccessKey":                     namesByID,
	"iam:agencies:create":                      "it names an account, and an account keeps its name",
	"iam:agencies:createServiceLinkedAgencyV5": "it names a service",
	"iam:agencies:createV5":                    namesNothing,
	"iam:groups:create":                        namesNothing,
	"iam:groups:createGroupV5":                 namesNothing,
	"iam:policies:createV5":                    namesNothing,
	"iam:roles:create":                         namesNothing,
	"iam:users:create":                         namesNothing,
	"iam:users:createUserV5":                   namesNothing,

	"ims:serverImages:create": namesByID,
	"kms:cmk:create":          namesNothing,
	"kps:SSHKeyPair:create":   "it can name a KMS key by its alias, and then kms:cmk:createDataKey is checked on the key's ID: a person is asked again, with the key",

	"nat:dnatRules:create":            namesByID,
	"nat:natGateways:create":          namesByID,
	"nat:privateNatDnatRules:create":  namesByID,
	"nat:privateNatGateways:create":   namesByID,
	"nat:privateNatSnatRules:create":  namesByID,
	"nat:privateNatTransitIps:create": namesByID,
	"nat:snatRules:create":            namesByID,
	"nat:transitSubnets:create":       namesByID,

	"obs:bucket:createBucket": namesNothing,
	"rds:backup:create":       namesByID,
	"rds:instance:create":     namesByID,
	"smn:template:create":     namesNothing,
	"smn:topic:create":        namesNothing,

	"vpc:securityGroupRules:create": namesByID,
	"vpc:securityGroups:create":     namesByID,
	"vpc:subnets:create":            namesByID,
	"vpc:vpcs:create":               namesNothing,
}

// notApprovable are the actions, besides reads, whose check names no
// resource and whose route has no ID either, and why. Such a call is
// refused without this table; it is for telling a rule's author, and
// TestEveryRouteIsPinnedOrRefused keeps it complete.
var notApprovable = map[string]string{
	"cts:notification:create": "it names a topic and an agency by name",
	"cts:notification:delete": "its query names the notifications",
	"cts:notification:update": "its body names the notification",
	"cts:tracker:create":      "it names a bucket and an agency by name",
	"cts:tracker:delete":      "it names trackers by name, or all of them",
	"cts:tracker:update":      "it names a tracker, a bucket and an agency by name",

	"ecs:cloudServers:createServers": "it names a key pair by name",
	"ecs:serverKeypairs:create":      "its body can name another resource, and not by an ID",

	"iam:agencies:grantRoleOnEnterpriseProject":  "its body names the agencies",
	"iam:agencies:revokeRoleOnEnterpriseProject": "its body names the agencies",

	"kms::generateRandom": "it acts on no resource",

	"kps::deleteFailedTask": "without a task ID it deletes every failed task",

	"rms:trackerConfig:delete": "there is one recorder, and it can be set again",
	"rms:trackerConfig:put":    "it names a bucket, a topic and an agency by name",

	"sts::decodeAuthorizationMessage": "it acts on no resource",
}

// ApprovableByRoute reports whether a check of action that names no
// resource can be approved, on a route with these parameters. If not, why
// is the reason, or "" when none has been written down.
func ApprovableByRoute(action string, params []string) (ok bool, why string) {
	if creates[action] != "" {
		return true, ""
	}
	pinned, unknown := false, false
	for _, p := range params {
		_, held := paramKinds[p]
		switch {
		case scopeParams[p]:
		case held || idParams[p]:
			pinned = true
		default:
			unknown = true
		}
	}
	if pinned && !unknown {
		return true, ""
	}
	if a, found := actions.Lookup(action); found && (a.Level == actions.List || a.Level == actions.Read) {
		return false, "it reads whatever there is"
	}
	return false, notApprovable[action]
}

// listed are actions that name a resource, and that still need a lister's
// hash of what they act on: without one they cannot be approved. Every
// check on an object is one too, as another object can take its key.
var listed = map[string]string{
	"kps:SSHKeyPair:bind":  "it binds the key pair later, by its name",
	"nat:snatRules:update": "it can name an EIP by its address, which another EIP can take",
	"smn:topic:publish":    "it can name a template by name, and its recipients change",
}

// paramKinds are the route parameters that hold a resource's ID, for the
// checks that name no resource, as most of the classic IAM routes do.
var paramKinds = map[string]inventory.Type{
	"agency_id": inventory.IAMAgencies, "group_id": inventory.IAMGroups, "user_id": inventory.IAMUsers,
	"backup_id": inventory.RDSBackups, "instance_id": inventory.RDSInstances,
}

// idParams hold an ID that is never given twice, of something that the
// inventory does not hold (or not always: a system policy).
var idParams = map[string]bool{"access_key": true, "policy_id": true, "role_id": true, "task_id": true}

// scopeParams say where a call acts, and not on what.
var scopeParams = map[string]bool{"project_id": true, "domain_id": true, "enterprise_project_id": true, "*": true}

func (s *Server) describeTargets(ctx context.Context, ts []approval.Target) ([]approval.Target, error) {
	snap, err := s.inventory.Collect(ctx)
	if err != nil {
		return nil, apierr.Internal(err)
	}
	return pinTargets(ctx, snap, s.accountOf(ctx), ts)
}

// pinTargets ties each target to one resource that exists now, by its ID,
// name and creation time, so that one made again under the same name is
// not taken for the one approved. If it cannot, the call cannot be
// approved: that is the rule, and creates are its only exception. After
// the targets come the other resources that the route names.
//
// What the caller learns must not tell whether something exists in an
// account that is not its own. So what is looked up is the caller's
// account's, or an agency of another account's, which looks the same
// whether it exists or not. Bucket names are global, and OBS itself tells
// a bucket of another account from none.
func pinTargets(ctx context.Context, snap inventory.Snapshot, account string, ts []approval.Target) ([]approval.Target, error) {
	// A lister pins what the inventory cannot, by a hash.
	hashed, named := map[string]bool{}, map[string]bool{}
	for _, t := range ts {
		switch {
		case t.For != "" && t.Hash != "":
			hashed[t.For+" "+t.Of] = true
		case t.For == "" && !t.Refused && !policy.NamesNone(t.URN):
			named[t.Action] = true
		}
	}
	out := make([]approval.Target, 0, len(ts))
	var more []approval.Target
	for _, t := range ts {
		if !t.Refused { // policy refused it, so nothing acts on it
			// A rule's update checks "every gateway" beside the rule
			// when the body names no gateway. The rule is what it is on.
			if t.For == "" && t.URN != "" && policy.NamesNone(t.URN) && named[t.Action] {
				out = append(out, t)
				continue
			}
			also, err := pinTarget(ctx, snap, account, &t, hashed[t.Action+" "+t.URN])
			if err != nil {
				return nil, fmt.Errorf("%w: %s %q", err, t.Action, t.URN)
			}
			more = append(more, also...)
		}
		out = append(out, t)
	}
	return append(out, more...), nil
}

func pinTarget(ctx context.Context, snap inventory.Snapshot, account string, t *approval.Target, hashed bool) (more []approval.Target, err error) {
	u, ok := authz.ParseURN(t.URN)
	self := t.For != "" && t.Hash != "" // a dependent that its lister has pinned
	if !ok || policy.NamesNone(t.URN) {
		switch {
		case self, hashed, t.For == "" && creates[t.Action] != "":
			return nil, nil
		case t.For != "":
			return nil, approval.ErrUnclear
		}
		return pinByRoute(ctx, snap, account, t)
	}
	if u.Service+":"+u.Type == "obs:object" {
		// Its bucket is not enough: another object can take its key.
		if !self && !hashed {
			return nil, approval.ErrUnclear
		}
		bucket, key, _ := strings.Cut(u.Path, "/")
		found := snap.Select(inventory.Filter{Type: inventory.OBSBuckets, ID: bucket})
		if len(found) != 1 {
			return nil, approval.ErrMissing
		}
		t.Name = key
		return []approval.Target{seen(found[0], t)}, nil
	}
	if listed[t.Action] != "" && t.For == "" && !hashed {
		return nil, approval.ErrUnclear
	}
	k, ok := targetKinds[u.Service+":"+u.Type]
	if !ok {
		if self || noTargetKinds[u.Service+":"+u.Type] != "" {
			return nil, nil
		}
		return nil, approval.ErrUnclear
	}
	if u.Account == "" && k.Type != inventory.OBSBuckets {
		u.Account = account
	}
	found := lookUp(ctx, snap, k, u)
	switch {
	case len(found) == 1:
		fill(t, found[0])
	case len(found) > 1:
		return nil, approval.ErrUnclear
	case u.Account != account && t.For == "" && strings.HasPrefix(t.Action, "sts:"):
		// Another account's agency. STS refuses one that does not exist
		// as one that does not trust the caller, and so does this.
	case !self && (t.For != "" || creates[t.Action] == ""):
		return nil, approval.ErrMissing
	}
	return nil, nil
}

// pinByRoute pins a target whose check named no resource, by the IDs in
// the route. A rule still sees "no resource"; a person sees which. A
// route without such an ID names its resource by a name in the query or
// the body, or acts on whatever there is: it cannot be approved.
func pinByRoute(ctx context.Context, snap inventory.Snapshot, account string, t *approval.Target) (more []approval.Target, err error) {
	rc := chi.RouteContext(ctx)
	if rc == nil || account == "" { // without one, Select looks in all
		return nil, approval.ErrUnclear
	}
	pinned := false
	for i, name := range rc.URLParams.Keys {
		typ, held := paramKinds[name]
		id := rc.URLParams.Values[i]
		switch {
		case scopeParams[name]:
		case id == "", !held && !idParams[name]:
			return nil, approval.ErrUnclear
		case !held:
			pinned = true
		default:
			found := snap.Select(inventory.Filter{AccountID: account, Type: typ, ID: id})
			if len(found) != 1 {
				return nil, approval.ErrMissing
			}
			if !t.Found {
				fill(t, found[0])
			} else if found[0].ID != t.ID {
				more = append(more, seen(found[0], t))
			}
			pinned = true
		}
	}
	if !pinned {
		return nil, approval.ErrUnclear
	}
	return more, nil
}

func fill(t *approval.Target, r inventory.Resource) {
	t.Found, t.ID, t.Name, t.Created = true, r.ID, r.Name, r.Created
}

// seen is a resource that a call on t also names.
func seen(r inventory.Resource, t *approval.Target) approval.Target {
	x := approval.Target{For: t.Action, Of: t.URN, Effect: approval.EffectUses}
	fill(&x, r)
	return x
}

// lookUp returns the resources that u could mean. It goes by the type,
// never by the ID alone: other types' IDs are names that a caller
// chooses.
func lookUp(ctx context.Context, snap inventory.Snapshot, k targetKind, u authz.URN) (found []inventory.Resource) {
	f := inventory.Filter{Type: k.Type, AccountID: u.Account, RegionID: u.Region, ID: u.Path}
	name, holder := "", ""
	switch {
	case k.ByName:
		f.ID, name = "", u.Path[strings.LastIndex(u.Path, "/")+1:]
	case k.In != inventory.Type{}:
		if holder, f.ID, _ = strings.Cut(u.Path, "/"); f.ID == "" {
			return nil
		}
	}
	means := func(r inventory.Resource) bool {
		switch {
		case k.ByName:
			return r.Name == name
		case k.In != inventory.Type{}:
			return slices.Contains(r.Relations, inventory.Ref{Relation: inventory.IsContainedIn, Type: k.In, ID: holder})
		}
		return true
	}
	// The same name can exist in two projects of one account, which a URN
	// does not tell apart. The call's own project does.
	for _, project := range []string{"", chi.URLParamFromCtx(ctx, "project_id")} {
		f.ProjectID, found = project, nil
		for _, r := range snap.Select(f) {
			if means(r) {
				found = append(found, r)
			}
		}
		if len(found) <= 1 {
			break
		}
	}
	return found
}
