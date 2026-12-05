package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/services/csms"
	"github.com/victor-akande/weistack/internal/services/cts"
	"github.com/victor-akande/weistack/internal/services/ecs"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/elb"
	"github.com/victor-akande/weistack/internal/services/evs"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/ims"
	"github.com/victor-akande/weistack/internal/services/kms"
	"github.com/victor-akande/weistack/internal/services/nat"
	"github.com/victor-akande/weistack/internal/services/obs"
	"github.com/victor-akande/weistack/internal/services/rds"
	"github.com/victor-akande/weistack/internal/services/smn"
	"github.com/victor-akande/weistack/internal/services/sts"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// tagKeysCoverage is each action prefix's TagKeysCovered and
// TagKeysPending, declared in its service's tagkeys_covered.go (#178).
var tagKeysCoverage = map[string]struct {
	covered []string
	pending string
}{
	"csms": {csms.TagKeysCovered, csms.TagKeysPending},
	"cts":  {cts.TagKeysCovered, cts.TagKeysPending},
	"ecs":  {ecs.TagKeysCovered, ecs.TagKeysPending},
	"eip":  {eip.TagKeysCovered, eip.TagKeysPending},
	"elb":  {elb.TagKeysCovered, elb.TagKeysPending},
	"evs":  {evs.TagKeysCovered, evs.TagKeysPending},
	"iam":  {iam.TagKeysCovered, iam.TagKeysPending},
	"ims":  {ims.TagKeysCovered, ims.TagKeysPending},
	"kms":  {kms.TagKeysCovered, kms.TagKeysPending},
	"nat":  {nat.TagKeysCovered, nat.TagKeysPending},
	"obs":  {obs.TagKeysCovered, obs.TagKeysPending},
	"rds":  {rds.TagKeysCovered, rds.TagKeysPending},
	"smn":  {smn.TagKeysCovered, smn.TagKeysPending},
	"sts":  {sts.TagKeysCovered, sts.TagKeysPending},
	"vpc":  {vpc.TagKeysCovered, vpc.TagKeysPending},
}

// Every action that supplies a tag condition key is covered by its
// service's tests, or the service says why not yet (#178).
func TestTagKeysHaveTests(t *testing.T) {
	t.Parallel()
	for _, name := range actions.TagKeyActions() {
		prefix, _, _ := strings.Cut(name, ":")
		c, ok := tagKeysCoverage[prefix]
		if !ok {
			t.Errorf("%s: no TagKeysCovered for %q; add tagkeys_covered.go to its service and list it here", name, prefix)
			continue
		}
		if !slices.Contains(c.covered, name) && c.pending == "" {
			t.Errorf("%s supplies tag keys but is not in %s.TagKeysCovered, and TagKeysPending is empty", name, prefix)
		}
	}
	for prefix, c := range tagKeysCoverage {
		for _, name := range c.covered {
			if !actions.TagKeysOf(name).Any() {
				t.Errorf("%s.TagKeysCovered lists %s, which supplies no tag keys", prefix, name)
			}
		}
	}
}
