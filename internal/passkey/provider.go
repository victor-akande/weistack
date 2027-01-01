package passkey

import (
	"encoding/hex"

	"github.com/go-webauthn/webauthn/protocol"
)

// The values of Key.Attachment, as WebAuthn names them: the passkey is on the
// device that the browser runs on, or on another one, such as a phone or a
// security key.
const (
	AttachedHere  = string(protocol.Platform)
	AttachedOther = string(protocol.CrossPlatform)
)

// providers are what keeps passkeys, by the model (AAGUID) that it gives.
// They are the common ones of the list that the makers keep together:
// https://github.com/passkeydeveloper/passkey-authenticator-aaguids
var providers = map[string]string{
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Password Manager",
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "Apple Passwords",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "iCloud Keychain (managed)",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
	"d3452668-01fd-4c12-926c-83a4204853aa": "Microsoft Password Manager",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome on Mac",
	"771b48fd-d3d4-4f74-9232-fc157ab0507a": "Edge on Mac",
	"b5397666-4885-aa6b-cebf-e52262a439a2": "Chromium",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"b78a0a55-6ef8-d246-a042-ba0f6d55050c": "LastPass",
	"b84e4048-15dc-4dd0-8640-f4f60813c8af": "NordPass",
	"50726f74-6f6e-5061-7373-50726f746f6e": "Proton Pass",
	"0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6": "Keeper",
	"f3809540-7f14-49c1-a8b3-8f813b225541": "Enpass",
	"fdb141b2-5d84-443e-8a35-4698c205a502": "KeePassXC",
	"eaecdef2-1c31-5634-8639-f1cbd9c00a08": "KeePassDX",
}

// Provider is the name of what keeps passkeys of this model, or "" when it is
// not known. It is what the device said, and nothing proves it: use it to
// help a person tell passkeys apart, never to decide.
func Provider(model string) string { return providers[model] }

// From says in words where a passkey was: see Key.Attachment.
func From(attachment string) string {
	switch attachment {
	case AttachedHere:
		return "the browser's device"
	case AttachedOther:
		return "another device"
	}
	return ""
}

// modelOf writes an AAGUID as usual. All zeros say nothing.
func modelOf(b []byte) string {
	if len(b) != 16 || [16]byte(b) == [16]byte{} {
		return ""
	}
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
