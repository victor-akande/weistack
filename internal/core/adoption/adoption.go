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
	// Announce is called with the buckets about to be adopted, before
	// anything is written. Its error stops the adoption and is returned.
	Announce func([]Bucket) error
}

// Status is where a bucket stands.
type Status string

// Statuses. Only a preview has those other than Adopted.
const (
	WouldAdopt   Status = "would_adopt"   // nobody's: adopting takes it
	Adopted      Status = "adopted"       // adopted, now or earlier
	KeyActive    Status = "key_active"    // its key is now an account's
	KeyInactive  Status = "key_inactive"  // its key is an account's inactive one
	AccountOwned Status = "account_owned" // an account made it
	NotFound     Status = "not_found"     // no such bucket
)

// Bucket is a bucket that was adopted, or one a preview shows.
type Bucket struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	// Reason says why the status is what it is.
	Reason string `json:"reason"`
	// Owner is the stored owner, which adoption does not change:
	// "anonymous", or the unknown access key that made the bucket.
	Owner   string    `json:"owner,omitempty"`
	Region  string    `json:"region,omitempty"`
	Created time.Time `json:"created,omitzero"`
	// AdoptedBy is the account of an adopted bucket, and AdoptedAt when.
	AdoptedBy string     `json:"adopted_by,omitempty"`
	AdoptedAt *time.Time `json:"adopted_at,omitempty"`
}

// Errors of an adoption, for the admin API to map.
var (
	ErrNotFound = errors.New("no such bucket")
	ErrRefused  = errors.New("the bucket cannot be adopted")
)
