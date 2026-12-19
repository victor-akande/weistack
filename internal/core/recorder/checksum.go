package recorder

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
)

// DefaultChecksumFields is the v0.7 field set included in a resource checksum
// (A13, B3). Each StateRecord stores the field names used to compute its
// Checksum so future releases can compare using the stored field set before
// silently extending it.
var DefaultChecksumFields = []string{
	"name",
	"tags",
	"properties",
	"relations",
	"ep_id",
	"state",
}

// ChecksumFieldsCopy returns a fresh copy of DefaultChecksumFields.
func ChecksumFieldsCopy() []string {
	return slices.Clone(DefaultChecksumFields)
}

// ComputeChecksum computes the lowercase hex SHA-256 over the RFC 8785
// canonical JSON object containing only the fields named in fields (A13, B3).
// When fields is empty, DefaultChecksumFields is used.
func ComputeChecksum(snap ResourceSnapshot, state string, fields []string) (string, error) {
	if len(fields) == 0 {
		fields = DefaultChecksumFields
	}
	norm := snap.normalized()
	payload := make(map[string]any, len(fields))
	for _, f := range fields {
		switch f {
		case "name":
			payload["name"] = norm.Name
		case "tags":
			payload["tags"] = norm.Tags
		case "properties":
			payload["properties"] = norm.Properties
		case "relations":
			payload["relations"] = norm.Relations
		case "ep_id":
			payload["ep_id"] = norm.EpID
		case "state":
			payload["state"] = state
		case "project_name":
			payload["project_name"] = norm.ProjectName
		case "ep_name":
			payload["ep_name"] = norm.EpName
		case "created":
			payload["created"] = norm.Created
		case "updated":
			payload["updated"] = norm.Updated
		case "provisioning_state":
			payload["provisioning_state"] = norm.ProvisioningState
		default:
			return "", fmt.Errorf("recorder: unknown checksum field %q", f)
		}
	}
	raw, err := canonicalJSON(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
