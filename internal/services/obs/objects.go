package obs

import (
	"context"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Object is the stored record of an object. Its body is a blob.
type Object struct {
	Key  string `json:"key"`
	Blob string `json:"blob"`
	Size int64  `json:"size"`
	// ETag is the hex MD5 of the body, without the quotes it is sent in.
	ETag        string `json:"etag"`
	ContentType string `json:"content_type"`
	// Headers are the standard headers stored with the object and
	// returned on download (Cache-Control, Content-Disposition, ...).
	Headers map[string]string `json:"headers,omitempty"`
	// Meta is the user metadata, keyed by the lowercase name that
	// follows "x-obs-meta-" or "x-amz-meta-".
	Meta     map[string]string `json:"meta,omitempty"`
	Modified time.Time         `json:"modified"`
	// SSE is the object's server-side encryption, if any.
	SSE *sse `json:"sse,omitempty"`
}

const (
	maxKeyBytes        = 1024
	defaultContentType = "binary/octet-stream"
	storageClass       = "STANDARD"
)

// storedHeaders are the request headers kept with an object.
var storedHeaders = []string{"Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language", "Expires"}

// objects returns the collection of one bucket's objects. Each bucket
// has its own, so listing a bucket never reads another's.
func (s *Service) objects(bucket string) store.Collection[Object] {
	return store.Of[Object](s.store, objectScope(bucket))
}

func objectScope(bucket string) store.Scope {
	return store.Scope{Region: globalRegion, ProjectID: store.Global, Kind: kindObjectPrefix + bucket}
}

// getObject returns an object of a bucket the caller owns, and the bucket.
func (s *Service) getObject(ctx context.Context, owner, bucket, key string) (b Bucket, obj Object, err error) {
	if b, err = s.bucketFor(ctx, owner, bucket); err != nil {
		return Bucket{}, Object{}, err
	}
	err = s.inBucket(ctx, owner, b, func() (err error) {
		obj, err = s.objects(bucket).Get(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			return errNoSuchKey
		}
		return err
	})
	return b, obj, err
}

// putObject, which runs in the bucket (inBucket), installs obj as the
// bucket's object, replacing and discarding any previous body under the same
// key. confirm, if given, is told what is under the key, and can refuse:
// nothing comes between that and the write.
func (s *Service) putObject(ctx context.Context, bucket string, obj Object, confirm func(now lookedUp) error) error {
	old, err := s.swapObject(ctx, bucket, obj, confirm)
	if err != nil {
		return err
	}
	if old.Blob != "" && old.Blob != obj.Blob {
		if err := s.blobs.remove(old.Blob); err != nil {
			s.log.WarnContext(ctx, "removing a replaced object body failed", "error", err)
		}
	}
	return nil
}

// swapObject stores obj's record and returns the one it replaced, if any.
func (s *Service) swapObject(ctx context.Context, bucket string, obj Object, confirm func(now lookedUp) error) (Object, error) {
	s.objectMu.Lock()
	defer s.objectMu.Unlock()
	old, err := s.lookUp(ctx, bucket, obj.Key)
	if err != nil {
		return Object{}, err
	}
	if confirm != nil {
		if err := confirm(old); err != nil {
			return Object{}, err
		}
	}
	if obj.Blob != "" && obj.Blob != old.object.Blob && !s.blobs.has(obj.Blob) {
		return Object{}, errBodyReset
	}
	return old.object, s.objects(bucket).Put(ctx, obj.Key, obj)
}

// confirmPut asks whether an upload or a copy may replace what is there now.
func confirmPut(ctx context.Context, b Bucket) func(lookedUp) error {
	return func(now lookedUp) error {
		return approval.Confirm(ctx, actionPutObject, []string{ObjectURN(b.Name, now.key)}, putEntries(b, now))
	}
}

// acceptPut is confirmPut for a write encrypted with enc, whose key it seals.
func (s *Service) acceptPut(ctx context.Context, b Bucket, enc *sse) func(lookedUp) error {
	confirm := confirmPut(ctx, b)
	return func(now lookedUp) error {
		if err := confirm(now); err != nil {
			return err
		}
		return s.sealUnderDefault(ctx, b.Region, enc)
	}
}

// deleteObjects, which runs in the bucket b (inBucket), removes the objects
// of keys and their bodies, and returns what failed for each. Deleting a key
// that does not exist succeeds, as in S3. When err is not nil, all were
// refused and nothing was deleted.
func (s *Service) deleteObjects(ctx context.Context, b Bucket, keys []string) (failed []error, err error) {
	taken, failed, err := s.takeObjects(ctx, b, keys)
	if err != nil {
		return nil, err
	}
	for i, o := range taken {
		if o.Blob != "" {
			failed[i] = s.blobs.remove(o.Blob)
		}
	}
	return failed, nil
}

// takeObjects removes the records of the objects of keys and returns them.
// All are looked at, and confirmed together, before the first goes, and no
// other write comes between.
func (s *Service) takeObjects(ctx context.Context, b Bucket, keys []string) (taken []Object, failed []error, err error) {
	s.objectMu.Lock()
	defer s.objectMu.Unlock()
	failed = make([]error, len(keys))
	now := make([]lookedUp, len(keys))
	var urns []string
	var entries []approval.Target
	for i, key := range keys {
		if now[i], failed[i] = s.lookUp(ctx, b.Name, key); failed[i] == nil {
			urns = append(urns, ObjectURN(b.Name, key))
			entries = append(entries, deleteEntry(b, now[i]))
		}
	}
	if len(urns) == 0 {
		return nil, failed, nil
	}
	if err := approval.Confirm(ctx, actionDeleteObject, urns, entries); err != nil {
		return nil, nil, err
	}
	taken = make([]Object, len(keys))
	for i, l := range now {
		if !l.found {
			continue
		}
		err := s.objects(b.Name).Delete(ctx, l.key)
		switch {
		case errors.Is(err, store.ErrNotFound): // named twice
		case err != nil:
			failed[i] = err
		default:
			taken[i] = l.object
		}
	}
	return taken, failed, nil
}

// userMeta collects user metadata from request headers of either dialect.
func userMeta(h http.Header) map[string]string {
	var meta map[string]string
	for name, values := range h {
		lower := strings.ToLower(name)
		for _, prefix := range []string{"x-obs-meta-", "x-amz-meta-"} {
			if key, ok := strings.CutPrefix(lower, prefix); ok && key != "" {
				if meta == nil {
					meta = make(map[string]string)
				}
				meta[key] = strings.Join(values, ",")
			}
		}
	}
	return meta
}

// describe fills an object's content type, stored headers and user
// metadata from request headers.
func describe(obj *Object, h http.Header) {
	obj.ContentType = h.Get("Content-Type")
	obj.Headers = nil
	for _, name := range storedHeaders {
		v := h.Get(name)
		if name == "Content-Encoding" {
			v = stripAWSChunked(v) // transport framing, not a property of the object
		}
		if v != "" {
			if obj.Headers == nil {
				obj.Headers = make(map[string]string)
			}
			obj.Headers[name] = v
		}
	}
	obj.Meta = userMeta(h)
}

func stripAWSChunked(encoding string) string {
	var kept []string
	for _, part := range strings.Split(encoding, ",") {
		if part = strings.TrimSpace(part); part != "" && part != "aws-chunked" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, ",")
}

func quote(etag string) string { return `"` + etag + `"` }

func (s *Service) handlePutObject(c *call) error {
	if src := c.vendorHeader("copy-source"); src != "" {
		return s.handleCopyObject(c, src)
	}
	ctx := c.r.Context()
	b, err := s.bucketFor(ctx, c.owner, c.target.Bucket)
	if err != nil {
		return err
	}
	if len(c.target.Key) > maxKeyBytes {
		return errKeyTooLong
	}
	enc, err := s.encryptionFor(c, b)
	if err != nil {
		return err
	}
	wrap, err := s.encrypter(c, b.Region, enc)
	if err != nil {
		return err
	}

	blob, size, sum, err := s.receive(c, wrap)
	if err != nil {
		return err
	}
	obj := Object{Key: c.target.Key, Blob: blob, Size: size, ETag: sum, Modified: s.now().UTC(), SSE: enc}
	describe(&obj, c.r.Header)
	if err := s.inBucket(ctx, c.owner, b, func() error { return s.putObject(ctx, b.Name, obj, s.acceptPut(ctx, b, enc)) }); err != nil {
		s.discard(ctx, blob)
		return err
	}
	c.writeSSEHeaders(enc)
	c.w.Header().Set("ETag", quote(obj.ETag))
	c.w.WriteHeader(http.StatusOK)
	return nil
}

// receive streams a request body into a new blob and returns the blob,
// its size and hex MD5. It decodes aws-chunked bodies and checks the
// body against Content-MD5, any declared decoded length and the size
// limit. On any failure nothing is left on disk. wrap, when given,
// encrypts what is stored.
func (s *Service) receive(c *call, wrap func(io.Writer) io.Writer) (blob string, size int64, sum string, err error) {
	// Validate what can be validated before reading the body.
	var wantMD5 string
	if raw := c.r.Header.Get("Content-MD5"); raw != "" {
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(decoded) != 16 {
			return "", 0, "", errInvalidDigest
		}
		wantMD5 = hex.EncodeToString(decoded)
	}
	if c.r.ContentLength > s.maxObjectSize && !sigcheck.AWSChunked(c.r) {
		return "", 0, "", errEntityTooLarge
	}

	var body io.Reader = c.r.Body
	wantSize := int64(-1)
	if sigcheck.AWSChunked(c.r) {
		body = newAWSChunkedReader(c.r.Body, sigcheck.ChunkVerifierFrom(c.r.Context()))
		if raw := c.r.Header.Get("x-amz-decoded-content-length"); raw != "" {
			n, ok := nonNegative(raw)
			if !ok {
				return "", 0, "", errInvalidArgument("x-amz-decoded-content-length is not a valid length")
			}
			if n > s.maxObjectSize {
				return "", 0, "", errEntityTooLarge
			}
			wantSize = n
		}
	}
	// One byte over the limit is enough to know the body is too large,
	// without writing all of it.
	body = io.LimitReader(body, s.maxObjectSize+1)

	blob = s.ids.UUID()
	size, sum, err = s.blobs.putThrough(blob, body, wrap)
	if err != nil {
		if errors.Is(err, errBadChunk) || errors.Is(err, io.ErrUnexpectedEOF) {
			return "", 0, "", errIncompleteBody
		}
		if errors.Is(err, sigcheck.ErrChunk) {
			return "", 0, "", errSignatureMismatch
		}
		return "", 0, "", err
	}
	switch {
	case size > s.maxObjectSize:
		err = errEntityTooLarge
	case wantSize >= 0 && size != wantSize:
		err = errIncompleteBody
	case wantMD5 != "" && wantMD5 != sum:
		err = errBadDigest
	}
	if err != nil {
		s.discard(c.r.Context(), blob)
		return "", 0, "", err
	}
	return blob, size, sum, nil
}

// discard removes a blob that will not be used, logging any failure.
func (s *Service) discard(ctx context.Context, blob string) {
	if err := s.blobs.remove(blob); err != nil {
		s.log.WarnContext(ctx, "removing an unused object body failed", "error", err)
	}
}

type copyObjectResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	XMLNS        string   `xml:"xmlns,attr"`
	LastModified string   `xml:"LastModified"`
	ETag         string   `xml:"ETag"`
}

// parseCopySource reads a copy-source header: "/bucket/key" or
// "bucket/key", URL-encoded, optionally with a version.
func parseCopySource(raw string) (bucket, key string, err error) {
	path, query, _ := strings.Cut(raw, "?")
	if v, _ := url.ParseQuery(query); v.Get("versionId") != "" && v.Get("versionId") != "null" {
		return "", "", errNotImplemented("copying a specific object version")
	}
	path, uerr := url.PathUnescape(strings.TrimPrefix(path, "/"))
	if uerr != nil {
		return "", "", errInvalidArgument("the copy source is not a valid URL-encoded path")
	}
	bucket, key, ok := strings.Cut(path, "/")
	if !ok || bucket == "" || key == "" {
		return "", "", errInvalidArgument("the copy source must have the form /bucket/key")
	}
	return bucket, key, nil
}

func (s *Service) handleCopyObject(c *call, source string) error {
	ctx := c.r.Context()
	srcBucket, srcKey, err := parseCopySource(source)
	if err != nil {
		return err
	}
	b, err := s.bucketFor(ctx, c.owner, c.target.Bucket)
	if err != nil {
		return err
	}
	if len(c.target.Key) > maxKeyBytes {
		return errKeyTooLong
	}
	srcBucketRec, src, err := s.getObject(ctx, c.owner, srcBucket, srcKey)
	if err != nil {
		return err
	}
	// Objects are not copied between regions (sdk-java-devg-obs obs_21_0805).
	// No page names the error, so it is the one for any bucket elsewhere.
	if err := c.atEndpoint(srcBucketRec); err != nil {
		return err
	}

	directive := strings.ToUpper(c.vendorHeader("metadata-directive"))
	switch directive {
	case "", "COPY", "REPLACE":
	default:
		return errInvalidArgument("the metadata directive must be COPY or REPLACE")
	}
	if srcBucket == c.target.Bucket && srcKey == c.target.Key && directive != "REPLACE" {
		return errInvalidRequest("This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata.")
	}

	dst := src
	dst.Key, dst.Blob, dst.Modified = c.target.Key, s.ids.UUID(), s.now().UTC()
	if directive == "REPLACE" {
		describe(&dst, c.r.Header)
	}
	// Reading an encrypted source needs its key. This is checked before a
	// data key is made for the copy, which can make the default key.
	if src.SSE.encrypted() {
		if err := authz.CheckDependency(c.r, "kms", "kms:cmk:decryptDataKey", keyResource(src.SSE.KeyURN)); err != nil {
			return err
		}
	}
	// The copy is encrypted as the request or the target bucket says, not
	// as its source was.
	enc, err := s.encryptionFor(c, b)
	if err != nil {
		return err
	}
	dst.SSE = enc
	// The copy is made of the record read above, whatever is there by now.
	if err := approval.Confirm(ctx, actionGetObject, []string{ObjectURN(srcBucket, srcKey)},
		sourceEntries(srcBucketRec, lookedUp{key: srcKey, object: src, found: true})); err != nil {
		return err
	}
	if err := s.copyBody(c, srcBucketRec.Region, src, b.Region, dst); err != nil {
		return err
	}
	if err := s.inBucket(ctx, c.owner, b, func() error { return s.putObject(ctx, b.Name, dst, s.acceptPut(ctx, b, enc)) }); err != nil {
		s.discard(ctx, dst.Blob)
		return err
	}
	c.writeSSEHeaders(enc)
	return c.writeXML(copyObjectResult{
		XMLNS: c.dialect.namespace(), LastModified: dst.Modified.Format(timeLayout), ETag: quote(dst.ETag),
	})
}

// byteRange is the part of an object a download asks for.
type byteRange struct {
	start, length int64
	partial       bool
}

// parseRange interprets a Range header for an object of the given size.
// As in S3, only a single range is honoured: a header that is malformed
// or names several ranges is ignored and the whole object is served. A
// well-formed range that cannot be satisfied is an error.
func parseRange(header string, size int64) (byteRange, error) {
	whole := byteRange{length: size}
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok || strings.Contains(spec, ",") {
		return whole, nil
	}
	first, last, ok := strings.Cut(strings.TrimSpace(spec), "-")
	if !ok {
		return whole, nil
	}

	if first == "" { // suffix: the last N bytes
		n, ok := nonNegative(last)
		switch {
		case !ok:
			return whole, nil
		case n == 0 || size == 0:
			return byteRange{}, errInvalidRange
		}
		n = min(n, size)
		return byteRange{start: size - n, length: n, partial: true}, nil
	}

	start, ok := nonNegative(first)
	if !ok {
		return whole, nil
	}
	end := size - 1
	if last != "" {
		e, ok := nonNegative(last)
		if !ok || e < start {
			return whole, nil
		}
		end = min(e, size-1)
	}
	if start >= size {
		return byteRange{}, errInvalidRange
	}
	return byteRange{start: start, length: end - start + 1, partial: true}, nil
}

// nonNegative parses a decimal integer that must not be negative.
func nonNegative(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n >= 0
}

// precondition evaluates the conditional request headers. It returns
// the status to answer with (304 or 412), or 0 to proceed.
func precondition(h http.Header, obj Object) int {
	etagMatches := func(list string) bool {
		for _, candidate := range strings.Split(list, ",") {
			candidate = strings.Trim(strings.TrimSpace(candidate), `"`)
			if candidate == "*" || candidate == obj.ETag {
				return true
			}
		}
		return false
	}
	modified := obj.Modified.Truncate(time.Second)

	if v := h.Get("If-Match"); v != "" && !etagMatches(v) {
		return http.StatusPreconditionFailed
	}
	if t, err := http.ParseTime(h.Get("If-Unmodified-Since")); err == nil && modified.After(t) {
		return http.StatusPreconditionFailed
	}
	if v := h.Get("If-None-Match"); v != "" {
		if etagMatches(v) {
			return http.StatusNotModified
		}
	} else if t, err := http.ParseTime(h.Get("If-Modified-Since")); err == nil && !modified.After(t) {
		return http.StatusNotModified
	}
	return 0
}

// responseOverrides are query parameters that replace a response header
// of a download, used by pre-signed links.
var responseOverrides = map[string]string{
	"response-content-type":        "Content-Type",
	"response-content-language":    "Content-Language",
	"response-expires":             "Expires",
	"response-cache-control":       "Cache-Control",
	"response-content-disposition": "Content-Disposition",
	"response-content-encoding":    "Content-Encoding",
}

// writeObjectHeaders sets the headers that describe an object.
func (c *call) writeObjectHeaders(obj Object) {
	h := c.w.Header()
	h.Set("ETag", quote(obj.ETag))
	h.Set("Last-Modified", obj.Modified.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	contentType := obj.ContentType
	if contentType == "" {
		contentType = defaultContentType
	}
	h.Set("Content-Type", contentType)
	for name, v := range obj.Headers {
		h.Set(name, v)
	}
	for key, v := range obj.Meta {
		h.Set(c.dialect.prefix()+"meta-"+key, v)
	}
	if c.dialect == dialectOBS {
		h.Set("x-obs-storage-class", storageClass)
	}
	q := c.r.URL.Query()
	for param, name := range responseOverrides {
		if v := q.Get(param); v != "" {
			h.Set(name, v)
		}
	}
}

// handleGetObject serves GET and HEAD of an object.
func (s *Service) handleGetObject(c *call) error {
	b, obj, err := s.getObject(c.r.Context(), c.owner, c.target.Bucket, c.target.Key)
	if err != nil {
		return err
	}
	if status := precondition(c.r.Header, obj); status == http.StatusPreconditionFailed {
		return errPreconditionFailed
	} else if status == http.StatusNotModified {
		c.w.Header().Set("ETag", quote(obj.ETag))
		c.w.Header().Set("Last-Modified", obj.Modified.UTC().Format(http.TimeFormat))
		c.w.WriteHeader(http.StatusNotModified)
		return nil
	}
	rng, err := parseRange(c.r.Header.Get("Range"), obj.Size)
	if err != nil {
		return err
	}

	// Open before writing any header, so a missing body or an unusable
	// key is still a clean error response.
	var body *io.SectionReader
	if c.r.Method != http.MethodHead {
		var block cipher.Block
		if obj.SSE.encrypted() {
			if block, err = s.readKey(c, b.Region, obj.SSE); err != nil {
				return err
			}
		}
		f, err := s.blobs.open(obj.Blob)
		if err != nil {
			return err
		}
		defer f.Close()
		var at io.ReaderAt = f
		if block != nil {
			at = decryptingReaderAt{r: f, block: block, iv: obj.SSE.IV}
		}
		body = io.NewSectionReader(at, rng.start, rng.length)
	}

	c.writeObjectHeaders(obj)
	c.writeSSEHeaders(obj.SSE)
	h := c.w.Header()
	h.Set("Content-Length", strconv.FormatInt(rng.length, 10))
	status := http.StatusOK
	if rng.partial {
		status = http.StatusPartialContent
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rng.start, rng.start+rng.length-1, obj.Size))
	}
	c.w.WriteHeader(status)
	if body != nil {
		// The response has started; a failure now can only be logged.
		if _, err := io.Copy(c.w, body); err != nil {
			s.log.DebugContext(c.r.Context(), "download interrupted", "key", obj.Key, "error", err)
		}
	}
	return nil
}

func (s *Service) handleDeleteObject(c *call) error {
	ctx := c.r.Context()
	b, err := s.bucketFor(ctx, c.owner, c.target.Bucket)
	if err != nil {
		return err
	}
	if err := s.inBucket(ctx, c.owner, b, func() error {
		failed, err := s.deleteObjects(ctx, b, []string{c.target.Key})
		if err != nil {
			return err
		}
		return failed[0]
	}); err != nil {
		return err
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

// maxBatchDelete is the most keys one batch delete may name.
const maxBatchDelete = 1000

type deleteRequest struct {
	Quiet   bool `xml:"Quiet"`
	Objects []struct {
		Key string `xml:"Key"`
	} `xml:"Object"`
}

type deletedKey struct {
	Key string `xml:"Key"`
}

type deleteError struct {
	Key     string `xml:"Key"`
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

type deleteResult struct {
	XMLName xml.Name      `xml:"DeleteResult"`
	XMLNS   string        `xml:"xmlns,attr"`
	Deleted []deletedKey  `xml:"Deleted"`
	Errors  []deleteError `xml:"Error"`
}

func (s *Service) handleDeleteObjects(c *call) error {
	ctx := c.r.Context()
	b, err := s.bucketFor(ctx, c.owner, c.target.Bucket)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(c.r.Body, maxConfigBody))
	if err != nil {
		return err
	}
	var req deleteRequest
	if err := xml.Unmarshal(raw, &req); err != nil || len(req.Objects) == 0 || len(req.Objects) > maxBatchDelete {
		return errMalformedXML
	}

	keys := make([]string, len(req.Objects))
	for i, o := range req.Objects {
		keys[i] = o.Key
	}
	denied, err := mayDelete(c.r, c.target.Bucket, keys)
	if err != nil {
		return err
	}

	var allowed []string
	for i, key := range keys {
		if denied[i] == nil {
			allowed = append(allowed, key)
		}
	}
	var failed []error
	if len(allowed) > 0 {
		if err := s.inBucket(ctx, c.owner, b, func() (err error) {
			failed, err = s.deleteObjects(ctx, b, allowed)
			return err
		}); err != nil {
			return err
		}
	}

	res := deleteResult{XMLNS: c.dialect.namespace()}
	for i, o := range req.Objects {
		// A key policy refused is reported in the result, as OBS reports
		// per-key errors.
		if denied[i] != nil {
			res.Errors = append(res.Errors, deleteError{Key: o.Key, Code: errAccessDenied.Code, Message: errAccessDenied.Message})
			continue
		}
		err := failed[0]
		failed = failed[1:]
		if err != nil {
			s.log.ErrorContext(ctx, "batch delete of one object failed", "key", o.Key, "error", err)
			res.Errors = append(res.Errors, deleteError{Key: o.Key, Code: "InternalError", Message: "We encountered an internal error. Please try again."})
			continue
		}
		// In quiet mode only failures are reported.
		if !req.Quiet {
			res.Deleted = append(res.Deleted, deletedKey{Key: o.Key})
		}
	}
	return c.writeXML(res)
}

// copyBody stores dst's body as a copy of src's: a link to the same
// bytes when neither is encrypted, or else read in clear and written
// under dst's encryption. The caller has checked the right to src's key.
func (s *Service) copyBody(c *call, srcRegion string, src Object, dstRegion string, dst Object) error {
	if !src.SSE.encrypted() && !dst.SSE.encrypted() {
		return s.blobs.link(src.Blob, dst.Blob)
	}
	in, err := s.plainReader(c, srcRegion, src.Blob, src.SSE)
	if err != nil {
		return err
	}
	defer in.Close()
	wrap, err := s.encrypter(c, dstRegion, dst.SSE)
	if err != nil {
		return err
	}
	_, _, err = s.blobs.putThrough(dst.Blob, in, wrap)
	return err
}
