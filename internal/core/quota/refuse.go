package quota

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Refuse records on the audit event of the request ctx belongs to that
// the limit k refused it. Services call it where Allows says no, before
// returning their own quota error.
func Refuse(ctx context.Context, k Key) {
	reqctx.From(ctx).SetDecision(audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByQuota, Detail: string(k)})
}
