package passkey

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(b []byte) (err error) {
	*h, err = hex.DecodeString(string(b))
	return err
}

type vector struct {
	Name              string   `json:"name"`
	AttestationObject hexBytes `json:"attestationObject"`
	ClientDataJSON    hexBytes `json:"clientDataJSON"`
	CredentialID      hexBytes `json:"credentialID"`
	Challenge         hexBytes `json:"challenge"`
	AuthenticatorData hexBytes `json:"authenticatorData"`
	Signature         hexBytes `json:"signature"`
	CredentialPubKey  hexBytes `json:"credentialPubKey"`
}

func (v vector) body(t *testing.T) []byte {
	t.Helper()
	response := map[string]string{"clientDataJSON": b64(v.ClientDataJSON)}
	if v.AttestationObject != nil {
		response["attestationObject"] = b64(v.AttestationObject)
	} else {
		response["authenticatorData"], response["signature"] = b64(v.AuthenticatorData), b64(v.Signature)
	}
	b, err := json.Marshal(map[string]any{"id": b64(v.CredentialID), "rawId": b64(v.CredentialID), "type": "public-key", "response": response})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The specification's own vectors. They are for example.org, and many are
// for a person who was not verified, was in a frame, or for a kind of
// attestation, all of which are refused here. So each case says how far
// its vector gets, and whether its signature is good.
func TestSpecificationVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Registrations, Assertions []vector }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	const rpID, origin = "example.org", "https://example.org"
	registrations := map[string]Step{
		"NoneES256": StepVerified, "NoneES256LongCredentialID": StepVerified,
		"NoneES256CrossOrigin": StepFramed, "NoneES256TopOrigin": StepFramed,
		"PackedSelfES256": StepAttestation, "PackedRS256WithMDS": StepAttestation, "PackedEdDSAWithMDS": StepVerified, "TPMES256": StepAttestation,
	}
	for _, v := range f.Registrations {
		t.Run("register "+v.Name, func(t *testing.T) {
			r, err := ParseRegistration(v.body(t))
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.verify(rpID, origin, v.Challenge, none)
			want, ok := registrations[v.Name]
			if got := stepOf(err); !ok || got != want {
				t.Errorf("refused at %q, want %q", got, want)
			}
			if want == StepVerified && r.library(rpID, origin, v.Challenge, false) != nil {
				t.Error("refused for more than the missing verification")
			}
		})
		delete(registrations, v.Name)
	}
	if len(registrations) != 0 {
		t.Errorf("no vector for %v", registrations)
	}
	n := 0
	for _, v := range f.Assertions {
		if v.Name == "NoneES256CrossOrigin" || v.Name == "NoneES256TopOrigin" {
			continue // the frame is seen before the signature
		}
		n++
		t.Run("assert "+v.Name, func(t *testing.T) {
			a, err := ParseAssertion(v.body(t))
			if err != nil {
				t.Fatal(err)
			}
			k := Key{ID: v.CredentialID, PublicKey: v.CredentialPubKey}
			if err := a.library(rpID, origin, v.Challenge, k, false); err != nil {
				t.Fatalf("a good signature: %v", err)
			}
			a.parsed.Response.Signature[len(a.parsed.Response.Signature)-1] ^= 1
			if err := a.library(rpID, origin, v.Challenge, k, false); stepOf(err) != StepSignature {
				t.Fatalf("a changed signature: %v", err)
			}
		})
	}
	if n < 7 {
		t.Errorf("only %d signatures checked", n)
	}
}
