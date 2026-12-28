package server

import (
	"fmt"

	"github.com/victor-akande/weistack/internal/core/audit"
)

// obsRows are those of objects. A check on one names its bucket and key,
// and another object can take its key. So pinTargets asks for a lister's
// hash of every object, whether or not its action has a row here: listed
// says why the actions without a lister stay refused.
var obsRows = approvalRows{
	listed: map[string]string{
		"obs:object:abortMultipartUpload":     "WeiStack does not list the parts that go with the upload",
		"obs:object:listMultipartUploadParts": "it reads whatever is there",
	},
	partly: map[string]string{
		"obs:object:getObject": ", except as the source of a copy, because it reads whatever is there",
		"obs:object:putObject": fmt.Sprintf(" with a body over %d KiB or in chunks, or with a query other than x-id=PutObject and a body that is not JSON or XML, because WeiStack cannot show it to a person", audit.MaxBodyBytes>>10),
	},
}
