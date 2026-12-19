package smn

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	kindTopic        = "smn.topic"
	kindTemplate     = "smn.template"
	kindSubscription = "smn.subscription"
	kindDelivery     = "smn.delivery"
	kindSigningKey   = "smn.signing_key"

	taskDeliver = "smn.message.deliver"

	vaultLabelExtension  = "weistack:smn:extension"
	vaultLabelLink       = "weistack:smn:link"
	vaultLabelSigningKey = "weistack:smn:signing-key"

	subStatusUnconfirmed = 0
	subStatusConfirmed   = 1
	subStatusCancelled   = 3

	// Limits from Huawei Cloud SMN API reference (research R§1.1–R§1.4) and
	// WeiStack decisions (W7).
	maxTopicNameLen         = 255            // R§1.1: 1-255 chars
	maxDisplayNameBytes     = 192            // R§1.1: up to 192 bytes
	maxAccessPolicyBytes    = 30 * 1024      // R§1.1: up to 30 KB
	maxIntroductionBytes    = 120            // R§1.1: up to 120 bytes
	maxTagsPerTopic         = 10             // R§1.1, W7: 10 tags per topic
	maxTagKeyLen            = 128            // R§1.1, W7: 1-128 chars
	maxTagValueLen          = 256            // R§1.1, W7: 0-256 chars
	maxPageLimit            = 100            // R§1.1: 1-100
	defaultPageLimit        = 100            // R§1.1: default 100
	maxRemarkBytes          = 128            // R§1.2: up to 128 bytes
	maxHeaderPairs          = 10             // R§1.2: up to 10 pairs
	maxHeaderTotal          = 1024           // R§1.2: up to 1,024 chars total
	maxEndpointLen          = 2048           // WeiStack decision: bounds stored/sent URLs
	confirmTokenTTL         = 48 * time.Hour // R§1.2: 48 h
	confirmTokenBytes       = 64             // R§0: 64 random bytes -> 128 hex chars
	maxTemplateNameLen      = 64             // R§1.4: 1-64 chars
	maxTemplateContentBytes = 256 * 1024     // R§1.4: up to 256 KB

	// Publishing and delivery limits (R§1.3, D6, W17).
	maxSubjectBytes          = 512             // R§1.3: up to 512 bytes
	maxMessageBytes          = 256 * 1024      // R§1.3: up to 256 KB
	defaultTTL               = 3600            // R§1.3: 3,600 s
	maxTTL                   = 86400           // R§1.3: 86,400 s
	maxTemplateTagKeyLen     = 21              // R§1.3: 1-21 chars
	maxTemplateTagValueBytes = 1024            // R§1.3: up to 1,024 bytes
	maxAttributeNameLen      = 32              // R§1.3: 1-32 chars
	deliveryTimeout          = 5 * time.Second // D6: 5 s
	deliveryRetries          = 3               // D6: 3 retries (up to 4 attempts)
	retryBackoff             = 1 * time.Second // WeiStack decision: 1, 2, 4 s
	maxPendingDeliveries     = 10000           // W17: bounded queue
	deliveryWorkers          = 4               // WeiStack decision: 4 workers
	maxDeliveryBodyBytes     = 2 * 1024 * 1024 // WeiStack decision: 2 MiB
	maxResponseReadBytes     = 64 * 1024       // WeiStack decision: 64 KiB read and discarded

	timeFormat = "2006-01-02T15:04:05Z"

	tagResourceTypeTopic = "smn_topic"
)

var (
	topicNameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	templateNameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	hex32RE         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	templateIDRE    = hex32RE
	epIDRE          = regexp.MustCompile(`^(0|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	topicURNRE      = regexp.MustCompile(`^urn:smn:([a-z0-9-]+):([0-9a-f]{32}):([A-Za-z0-9][A-Za-z0-9_-]*)$`)
	attributeNameRE = regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)
)

// Topic is a persisted SMN topic record, keyed by Name in kind "smn.topic".
type Topic struct {
	ID                  string `json:"id"` // topic_id, Hex32
	Name                string `json:"name"`
	DisplayName         string `json:"display_name"`
	EnterpriseProjectID string `json:"enterprise_project_id"` // default "0"
	PushPolicy          int    `json:"push_policy"`           // always 0
	AccessPolicy        string `json:"access_policy"`         // verbatim; "" is unset
	Introduction        string `json:"introduction"`          // verbatim; "" is unset
	Tags                []Tag  `json:"tags"`
	CreatedAt           int64  `json:"created_at"` // ms
	UpdatedAt           int64  `json:"updated_at"`
	AttributesUpdatedAt int64  `json:"attributes_updated_at"`
}

// Tag is a key/value tag stored on a Topic.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Template is a persisted SMN message template record, keyed by ID in kind
// "smn.template".
type Template struct {
	ID        string   `json:"id"` // message_template_id, Hex32
	Name      string   `json:"name"`
	Protocol  string   `json:"protocol"` // "default" when not given
	Content   string   `json:"content"`
	TagNames  []string `json:"tag_names"` // the {name} placeholders, in order of first use
	CreatedAt int64    `json:"created_at"`
	UpdatedAt int64    `json:"updated_at"`
}

// Subscription is a persisted SMN subscription record, keyed by ID in kind
// "smn.subscription".
type Subscription struct {
	ID              string            `json:"id"` // Hex32, the URN's suffix
	TopicName       string            `json:"topic_name"`
	Protocol        string            `json:"protocol"`
	Endpoint        string            `json:"endpoint"`
	Remark          string            `json:"remark"`
	Status          int               `json:"status"`                     // 0 unconfirmed, 1 confirmed, 3 cancelled
	Header          map[string]string `json:"header,omitempty"`           // extension.header, keys lower-cased
	SealedExtension []byte            `json:"sealed_extension,omitempty"` // the rest of extension, vault-sealed
	TokenHash       string            `json:"token_hash,omitempty"`       // hex SHA-256 of the live token
	TokenExpiresAt  int64             `json:"token_expires_at,omitempty"` // ms
	CreatedAt       int64             `json:"created_at"`
	UpdatedAt       int64             `json:"updated_at"`
}

// Delivery is a persisted outbound HTTP/HTTPS delivery in kind "smn.delivery".
type Delivery struct {
	ID             string `json:"id"`
	SubscriptionID string `json:"subscription_id"`
	TopicName      string `json:"topic_name"`
	Type           string `json:"type"` // Notification | SubscriptionConfirmation | UnsubscribeConfirmation
	MessageID      string `json:"message_id"`
	Subject        string `json:"subject,omitempty"`
	Message        string `json:"message"`
	SealedLink     []byte `json:"sealed_link,omitempty"` // subscribe_url with its token, vault-sealed
	Timestamp      string `json:"timestamp"`             // first send, YYYY-MM-DDTHH:MM:SSZ
	Attempts       int    `json:"attempts"`
	NextAt         int64  `json:"next_at"`    // ms
	ExpiresAt      int64  `json:"expires_at"` // ms; publish time + time_to_live
	OriginRequest  string `json:"origin_request,omitempty"`
	OriginTrace    string `json:"origin_trace,omitempty"`
	AccountID      string `json:"account_id,omitempty"`
}

// SigningKey is a per-region RSA signing key and self-signed certificate
// stored in kind "smn.signing_key" under {Region, store.Global}.
type SigningKey struct {
	ID        string `json:"id"` // SMN_{region}_{uuid}.pem
	CertPEM   string `json:"cert_pem"`
	SealedKey []byte `json:"sealed_key"` // PKCS#8 PEM, vault-sealed
	CreatedAt int64  `json:"created_at"`
}

func validTopicName(name string) bool {
	return len(name) >= 1 && len(name) <= maxTopicNameLen && topicNameRE.MatchString(name)
}

func topicURN(t Tenant, name string) string {
	return "urn:smn:" + t.Region + ":" + t.ProjectID + ":" + name
}

func parseTopicURN(raw string) (region, projectID, name string, ok bool) {
	m := topicURNRE.FindStringSubmatch(raw)
	if len(m) != 4 || len(m[3]) > maxTopicNameLen {
		return "", "", "", false
	}
	return m[1], m[2], m[3], true
}

func subscriptionURN(t Tenant, topicName, subID string) string {
	return topicURN(t, topicName) + ":" + subID
}

// parseSubscriptionURN splits raw on its last ":" and validates the leading
// topic URN and trailing 32-hex subscription ID.
func parseSubscriptionURN(raw string) (region, projectID, topicName, subID string, ok bool) {
	idx := strings.LastIndexByte(raw, ':')
	if idx < 0 {
		return "", "", "", "", false
	}
	subID = raw[idx+1:]
	if !hex32RE.MatchString(subID) {
		return "", "", "", "", false
	}
	region, projectID, topicName, ok = parseTopicURN(raw[:idx])
	if !ok {
		return "", "", "", "", false
	}
	return region, projectID, topicName, subID, true
}

func formatTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(timeFormat)
}

func parsePaging(r *http.Request) (offset, limit int, err error) {
	offset = 0
	limit = defaultPageLimit
	q := r.URL.Query()
	if raw := q.Get("offset"); raw != "" {
		v, convErr := strconv.Atoi(raw)
		if convErr != nil || v < 0 {
			return 0, 0, errOffsetLimitInvalid
		}
		offset = v
	}
	if raw := q.Get("limit"); raw != "" {
		v, convErr := strconv.Atoi(raw)
		if convErr != nil || v < 1 || v > maxPageLimit {
			return 0, 0, errOffsetLimitInvalid
		}
		limit = v
	}
	return offset, limit, nil
}

func pageSlice[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return []T{}
	}
	end := min(offset+limit, len(items))
	return items[offset:end]
}

// urnParam returns the path parameter key with percent-escapes decoded. The
// router matches on the raw path, so a client that escapes the URN's colons
// (urn%3Asmn%3A...) would otherwise reach parseTopicURN undecoded; Huawei's
// gateway decodes the path first, so both forms are the same URN. An invalid
// escape is returned as is and fails URN validation (SMN.0005).
func urnParam(r *http.Request, key string) string {
	raw := chi.URLParam(r, key)
	if v, err := url.PathUnescape(raw); err == nil {
		return v
	}
	return raw
}
