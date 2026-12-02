package smn

import (
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const (
	kindTopic    = "smn.topic"
	kindTemplate = "smn.template"

	// Limits from Huawei Cloud SMN API reference (research R§1.1–R§1.4) and
	// WeiStack decisions (W7).
	maxTopicNameLen         = 255        // R§1.1: 1-255 chars
	maxDisplayNameBytes     = 192        // R§1.1: up to 192 bytes
	maxAccessPolicyBytes    = 30 * 1024  // R§1.1: up to 30 KB
	maxIntroductionBytes    = 120        // R§1.1: up to 120 bytes
	maxTagsPerTopic         = 10         // R§1.1, W7: 10 tags per topic
	maxTagKeyLen            = 128        // R§1.1, W7: 1-128 chars
	maxTagValueLen          = 256        // R§1.1, W7: 0-256 chars
	maxPageLimit            = 100        // R§1.1: 1-100
	defaultPageLimit        = 100        // R§1.1: default 100
	maxTemplateNameLen      = 64         // R§1.4: 1-64 chars
	maxTemplateContentBytes = 256 * 1024 // R§1.4: up to 256 KB

	timeFormat = "2006-01-02T15:04:05Z"

	tagResourceTypeTopic = "smn_topic"
)

var (
	topicNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$`)
	templateNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	templateIDRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	epIDRE         = regexp.MustCompile(`^(0|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	topicURNRE     = regexp.MustCompile(`^urn:smn:([a-z0-9-]+):([0-9a-f]{32}):([A-Za-z0-9][A-Za-z0-9_-]{0,254})$`)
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

func topicURN(t Tenant, name string) string {
	return "urn:smn:" + t.Region + ":" + t.ProjectID + ":" + name
}

func parseTopicURN(raw string) (region, projectID, name string, ok bool) {
	m := topicURNRE.FindStringSubmatch(raw)
	if len(m) != 4 {
		return "", "", "", false
	}
	return m[1], m[2], m[3], true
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
