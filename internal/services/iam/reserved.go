package iam

import (
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/auth"
)

// agentPrefix starts the names of the users and agencies `weistack agent
// create` makes. Only the WeiStack administrator may give a user or an
// agency such a name, in -iam=accept as in -iam=enforce: anyone else with
// IAM rights could otherwise make a look-alike agent, one that people and
// tools would take for a WeiStack agent.
const agentPrefix = agents.Prefix

// reservedNote ends the message of every refusal of a reserved name.
const reservedNote = "names starting with " + agentPrefix + " are reserved for weistack agent create"

// The refusals keep each API's code for an invalid name: 1101 for classic
// and Keystone users, PAP5.0257 for IAM 5.0 users (5.0 documents no user
// name code; it answers an invalid name with the invalid input code),
// IAM.0073 for classic agencies and PAP5.0029 for 5.0 agencies.
var (
	errReservedUser     = apierr.New(http.StatusBadRequest, "1101", "Invalid username. The %s.", reservedNote)
	errV5ReservedUser   = apierr.New(http.StatusBadRequest, "PAP5.0257", "the input is invalid: %s", reservedNote)
	errV5ReservedAgency = apierr.New(http.StatusBadRequest, "PAP5.0029", "invalid agency name: %s", reservedNote)
)

// errReservedAgency is IAM.0073, the classic invalid field, for a reserved
// agency name.
func errReservedAgency(name string) *apierr.Error {
	return apierr.New(http.StatusBadRequest, "IAM.0073", "Invalid input for field 'name'. The value is '%s'. The %s.", name, reservedNote)
}

// reservedName reports whether r may not give a user or an agency name:
// the name starts with agentPrefix, ignoring case, and r's caller is not
// the WeiStack administrator.
func reservedName(r *http.Request, name string) bool {
	if !strings.HasPrefix(strings.ToLower(name), agentPrefix) {
		return false
	}
	id := auth.FromContext(r.Context())
	return !id.Known || !id.Principal.Admin
}
