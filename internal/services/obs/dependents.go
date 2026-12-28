package obs

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// The actions that OBS's listers and Confirm calls know.
const (
	actionPutObject    = "obs:object:putObject"
	actionGetObject    = "obs:object:getObject"
	actionDeleteObject = "obs:object:deleteObject"
	actionDeleteBucket = "obs:bucket:deleteBucket"
)

// ApprovalListers implements approval.DependentLister. An object is not in
// the inventory, and another one can take its key. So each lister gives a
// closer look at the target itself, with a hash of what is under the key
// now.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionPutObject:    s.listPutObject,
		actionGetObject:    s.listGetObject,
		actionDeleteObject: s.listDeleteObject,
		actionDeleteBucket: s.listDeleteBucket,
	}
}

// asked returns the call that r makes, and the name of its operation, as
// serve finds them. The operation is "" when serve would refuse the path.
func (s *Service) asked(r approval.Request) (*call, string) {
	// The gate passes the bucket as the host spelled it, for the signature.
	c := &call{r: &http.Request{Method: r.Method, URL: &url.URL{RawQuery: r.RawQuery}, Header: r.Header}}
	var err error
	if c.target, err = resolveIn(strings.ToLower(r.Bucket), r.Path); err != nil {
		return c, ""
	}
	op, _ := s.route(c)
	return c, op
}

// unread stands for a call that names something that is not there, or that
// the handler refuses: it cannot be approved.
func unread(t approval.Target) ([]approval.Target, error) {
	return []approval.Target{{Of: t.URN}}, nil
}

// objectOf returns the bucket and the key that an object's URN names.
func objectOf(urn string) (target, bool) {
	u, ok := authz.ParseURN(urn)
	bucket, key, both := strings.Cut(u.Path, "/")
	return target{Bucket: bucket, Key: key}, ok && both && bucket != ""
}

// listed returns the bucket called name, if it is the account's. Of any
// other a person is told nothing, as the call fails.
func (s *Service) listed(ctx context.Context, w approval.Where, name string) (b Bucket, ok bool, err error) {
	b, err = s.buckets().Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalidScope) {
		return Bucket{}, false, nil
	}
	return b, err == nil && w.AccountID != "" && b.owner() == auth.AccountOwnerPrefix+w.AccountID, err
}

// lookedUp is what is stored under a key, if anything.
type lookedUp struct {
	key    string
	object Object
	found  bool
}

// lookUp reads what is under a key of the bucket.
func (s *Service) lookUp(ctx context.Context, bucket, key string) (lookedUp, error) {
	o, err := s.objects(bucket).Get(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return lookedUp{key: key}, nil
	}
	return lookedUp{key: key, object: o, found: err == nil}, err
}

// listPutObject lists what an upload, a copy, or a step of a multipart
// upload replaces and uses. It takes no lock.
func (s *Service) listPutObject(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	c, op := s.asked(r)
	if at, ok := objectOf(t.URN); !ok || at != c.target || opActions[op].action != actionPutObject {
		return unread(t)
	}
	b, ok, err := s.listed(ctx, w, c.target.Bucket)
	if err != nil {
		return nil, err
	}
	if !ok {
		return unread(t)
	}
	q := c.r.URL.Query()
	switch op {
	case "InitiateMultipartUpload":
		return startEntries(b, c.target.Key), nil
	case "UploadPart":
		u, ok, err := s.listedUpload(ctx, c)
		number, nerr := strconv.Atoi(q.Get("partNumber"))
		if err != nil {
			return nil, err
		}
		if !ok || nerr != nil {
			return unread(t)
		}
		return partEntries(b, u, number), nil
	case "CopyObject":
		if _, _, err := parseCopySource(c.vendorHeader("copy-source")); err != nil {
			return unread(t)
		}
	}
	now, err := s.lookUp(ctx, b.Name, c.target.Key)
	if err != nil {
		return nil, err
	}
	if op != "CompleteMultipartUpload" {
		return putEntries(b, now), nil
	}
	u, ok, err := s.listedUpload(ctx, c)
	if err != nil {
		return nil, err
	}
	var req completeRequest
	if !ok || xml.Unmarshal(r.Body, &req) != nil {
		return unread(t)
	}
	chosen, err := selectParts(req, u)
	if err != nil {
		return unread(t)
	}
	return completeEntries(b, now, u, chosen), nil
}

// listedUpload returns the multipart upload that c names, if it is one of
// c's key.
func (s *Service) listedUpload(ctx context.Context, c *call) (u Upload, ok bool, err error) {
	u, err = s.uploads(c.target.Bucket).Get(ctx, c.r.URL.Query().Get("uploadId"))
	if errors.Is(err, store.ErrNotFound) {
		return Upload{}, false, nil
	}
	return u, err == nil && u.Key == c.target.Key, err
}

// listGetObject lists the source of a copy. A read of an object is not
// approved: a person cannot tell what it is used for. It takes no lock.
func (s *Service) listGetObject(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	c, op := s.asked(r)
	if op != "CopyObject" {
		return unread(t)
	}
	bucket, key, err := parseCopySource(c.vendorHeader("copy-source"))
	if at, ok := objectOf(t.URN); err != nil || !ok || at != (target{Bucket: bucket, Key: key}) {
		return unread(t)
	}
	b, ok, err := s.listed(ctx, w, bucket)
	if err != nil {
		return nil, err
	}
	if !ok {
		return unread(t)
	}
	now, err := s.lookUp(ctx, b.Name, key)
	if err != nil {
		return nil, err
	}
	if !now.found {
		return unread(t)
	}
	return sourceEntries(b, now), nil
}

// listDeleteObject lists what a delete, or a batch of them, removes under
// t's key. It takes no lock.
func (s *Service) listDeleteObject(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	c, op := s.asked(r)
	at, ok := objectOf(t.URN)
	if !ok || opActions[op].action != actionDeleteObject && op != "DeleteObjects" || at.Bucket != c.target.Bucket {
		return unread(t)
	}
	b, ok, err := s.listed(ctx, w, at.Bucket)
	if err != nil {
		return nil, err
	}
	if !ok {
		return unread(t)
	}
	now, err := s.lookUp(ctx, b.Name, at.Key)
	if err != nil {
		return nil, err
	}
	return []approval.Target{deleteEntry(b, now)}, nil
}

// listDeleteBucket lists the bucket itself. One that is not there is unread:
// it may be made before the server looks for it. It takes no lock.
func (s *Service) listDeleteBucket(ctx context.Context, _ approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok {
		return unread(t)
	}
	b, err := s.buckets().Get(ctx, u.Path)
	if errors.Is(err, store.ErrNotFound) {
		return unread(t)
	}
	if err != nil {
		return nil, err
	}
	return bucketEntries(b), nil
}

// hashIn is the hash of something in b. A bucket made again under its name
// has another ID. One made by v0.7 or earlier has none, and is told by its
// time.
func hashIn(b Bucket, kind string, parts ...string) string {
	return approval.HashOf(append([]string{kind, b.Name, b.ID, instant(b.Created)}, parts...)...)
}

func instant(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func shownTime(t time.Time) string { return t.UTC().Format(time.DateTime) }

// objectEntry is what is under a key now. The ID of its body is new with
// each write, so the same bytes written again are another object.
func objectEntry(b Bucket, l lookedUp, effect string) approval.Target {
	urn := ObjectURN(b.Name, l.key)
	if !l.found {
		return approval.Target{URN: urn, Of: urn, Effect: approval.EffectUses, Name: "nothing is there", Hash: hashIn(b, "object", l.key, "none")}
	}
	o := l.object
	return approval.Target{
		URN: urn, Of: urn, Effect: effect,
		Name: fmt.Sprintf("%d bytes, written %s", o.Size, shownTime(o.Modified)),
		Hash: hashIn(b, "object", l.key, o.Blob, o.ETag, strconv.FormatInt(o.Size, 10), instant(o.Modified)),
	}
}

func deleteEntry(b Bucket, l lookedUp) approval.Target {
	return objectEntry(b, l, approval.EffectDeleted)
}

// putEntries are those of an upload and of a copy, for what it writes.
func putEntries(b Bucket, l lookedUp) []approval.Target {
	e := objectEntry(b, l, approval.EffectReplaced)
	if !l.found {
		e.Name = "nothing: this makes a new object"
	}
	return []approval.Target{e}
}

// sourceEntries are those of a copy, for what it reads.
func sourceEntries(b Bucket, l lookedUp) []approval.Target {
	return []approval.Target{objectEntry(b, l, approval.EffectUses)}
}

// startEntries are those of the start of a multipart upload.
func startEntries(b Bucket, key string) []approval.Target {
	urn := ObjectURN(b.Name, key)
	return []approval.Target{{
		URN: urn, Of: urn, Effect: approval.EffectUses,
		Name: "starts an upload and replaces nothing yet", Hash: hashIn(b, "start", key),
	}}
}

// partEntries are those of a part: its upload, and the part of that number
// that it replaces, if any.
func partEntries(b Bucket, u Upload, number int) []approval.Target {
	urn, old := ObjectURN(b.Name, u.Key), u.Parts[number]
	name := uploadName(u) + ", which has no part " + strconv.Itoa(number)
	if old.Blob != "" {
		name = fmt.Sprintf("%s, and replaces its part %d of %d bytes", uploadName(u), number, old.Size)
	}
	return []approval.Target{{
		URN: urn, Of: urn, Effect: approval.EffectUses, ID: u.ID, Name: name,
		Hash: hashIn(b, "part", u.Key, u.ID, instant(u.Initiated), strconv.Itoa(number), old.Blob),
	}}
}

// completeEntries are those of the end of a multipart upload: the object
// that it replaces, the parts that the request chose, and those that it
// did not, which go too.
func completeEntries(b Bucket, l lookedUp, u Upload, chosen []Part) []approval.Target {
	urn, size := ObjectURN(b.Name, u.Key), int64(0)
	parts := make([]string, 0, 4+len(chosen)+2*len(u.Parts))
	parts = append(parts, u.Key, u.ID, instant(u.Initiated), strconv.Itoa(len(chosen)))
	for _, p := range chosen {
		size += p.Size
		parts = append(parts, p.Blob)
	}
	for _, n := range slices.Sorted(maps.Keys(u.Parts)) {
		parts = append(parts, strconv.Itoa(n), u.Parts[n].Blob)
	}
	name := fmt.Sprintf("%s, %d of its parts, %d bytes", uploadName(u), len(chosen), size)
	switch dropped := len(u.Parts) - len(chosen); {
	case dropped == 1:
		name += ", drops 1 other part"
	case dropped > 1:
		name += fmt.Sprintf(", drops %d other parts", dropped)
	}
	return append(putEntries(b, l), approval.Target{
		URN: urn, Of: urn, Effect: approval.EffectUses, ID: u.ID, Name: name,
		Hash: hashIn(b, "complete", parts...),
	})
}

func uploadName(u Upload) string {
	return "the upload " + u.ID + " started " + shownTime(u.Initiated)
}

// bucketEntries are those of a bucket's delete.
func bucketEntries(b Bucket) []approval.Target {
	urn := BucketURN(b.Name)
	return []approval.Target{{
		URN: urn, Of: urn, Effect: approval.EffectDeleted, ID: b.Name, Name: b.Name, Created: b.Created, Hash: hashIn(b, "bucket"),
	}}
}
