package rds

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchTagAddAction":  reqbody.Of[batchTagsRequest](),
	"CreateInstance":     reqbody.Of[CreateInstanceOption](),
	"CreateManualBackup": reqbody.Of[CreateBackupOption](),
	"InstanceAction":     reqbody.Of[actionRequest](),
}
