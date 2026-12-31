package kps

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"AssociateKeypair":         reqbody.Of[associateKeypairRequest](),
	"BatchAssociateKeypair":    reqbody.Of[batchAssociateRequest](),
	"BatchExportPrivateKey":    reqbody.Of[[]batchExportItem](),
	"BatchImportKeypair":       reqbody.Of[[]createKeypairRequest](),
	"CreateKeypair":            reqbody.Of[createKeypairRequest](),
	"DisassociateKeypair":      reqbody.Of[disassociateKeypairRequest](),
	"ExportPrivateKey":         reqbody.Of[exportPrivateKeyRequest](),
	"ImportPrivateKey":         reqbody.Of[importPrivateKeyRequest](),
	"UpdateKeypairDescription": reqbody.Of[updateDescriptionRequest](),
}
