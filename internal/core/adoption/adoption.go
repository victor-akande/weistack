// Package adoption holds what the OBS service and the admin API share
// about adopting buckets made without a known access key (#300): the
// request, the answer and the errors. OBS keeps the records
// (internal/services/obs/adopt.go).
package adoption

import (
	"errors"
	"time"
)

// Request asks for buckets to be adopted by an account.
type Request struct {
	// Account is the ID of the account that adopts them.
	Account string
	// Buckets names them; none is adopted unless all can be.
	Buckets []string
	// All adopts every bucket that can be, in place of Buckets.
	All bool
	// DryRun changes nothing: the answer is what would be adopted.
	DryRun bool
}

// Bucket is a bucket that was, or on a dry run would be, adopted.
type Bucket struct {
	Name string `json:"name"`
	// Owner is the stored owner, which adoption does not change:
	// "anonymous", or the unknown access key that made the bucket.
	Owner   string    `json:"owner"`
	Region  string    `json:"region"`
	Created time.Time `json:"created"`
	// AdoptedBy is the account, and AdoptedAt when. A dry run has neither.
	AdoptedBy string     `json:"adopted_by,omitempty"`
	AdoptedAt *time.Time `json:"adopted_at,omitempty"`
}

// Errors of an adoption, for the admin API to map.
var (
	ErrNotFound = errors.New("no such bucket")
	ErrRefused  = errors.New("the bucket cannot be adopted")
)
