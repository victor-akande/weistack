package smn

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/store"
)

const signingKeyBits = 2048

var certUUIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ensureSigningKey returns the per-region RSA 2048 signing key and self-signed
// certificate, creating and persisting them on first use.
func (s *Service) ensureSigningKey(ctx context.Context, region string) (SigningKey, *rsa.PrivateKey, error) {
	s.signMu.Lock()
	defer s.signMu.Unlock()

	col := s.signingKeys(region)
	existing, err := col.List(ctx, nil)
	if err != nil {
		return SigningKey{}, nil, err
	}
	if len(existing) > 0 {
		return s.openSigningKey(existing[0])
	}

	priv, err := rsa.GenerateKey(rand.Reader, signingKeyBits)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: generate signing key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: generate cert serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}

	now := s.clock.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "WeiStack SMN signing " + region,
			Organization: []string{"WeiStack"},
		},
		NotBefore:          now,
		NotAfter:           now.AddDate(10, 0, 0),
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage:           x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: create signing cert: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}))

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: marshal signing key: %w", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8,
	}))

	sealedKey, err := s.vault.Seal(keyPEM, vaultLabelSigningKey)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: seal signing key: %w", err)
	}

	id := fmt.Sprintf("SMN_%s_%s.pem", region, s.ids.UUID())
	rec := SigningKey{
		ID:        id,
		CertPEM:   certPEM,
		SealedKey: sealedKey,
		CreatedAt: now.UnixMilli(),
	}
	if err := col.Create(ctx, id, rec); err != nil {
		if errors.Is(err, store.ErrExists) {
			stored, getErr := col.Get(ctx, id)
			if getErr == nil {
				return s.openSigningKey(stored)
			}
			list, listErr := col.List(ctx, nil)
			if listErr == nil && len(list) > 0 {
				return s.openSigningKey(list[0])
			}
		}
		return SigningKey{}, nil, err
	}
	return rec, priv, nil
}

func (s *Service) openSigningKey(rec SigningKey) (SigningKey, *rsa.PrivateKey, error) {
	keyPEM, err := s.vault.Open(rec.SealedKey, vaultLabelSigningKey)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: open signing key: %w", err)
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return SigningKey{}, nil, errors.New("smn: invalid signing key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return SigningKey{}, nil, fmt.Errorf("smn: parse signing key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return SigningKey{}, nil, fmt.Errorf("smn: signing key is %T, want *rsa.PrivateKey", parsed)
	}
	return rec, rsaKey, nil
}

func stringToSign(fields map[string]any) (string, error) {
	typ, _ := fields["type"].(string)
	var keys []string
	switch typ {
	case "Notification":
		keys = []string{"message", "message_id", "subject", "timestamp", "topic_urn", "type"}
	case "SubscriptionConfirmation", "UnsubscribeConfirmation":
		keys = []string{"message", "message_id", "subscribe_url", "timestamp", "topic_urn", "type"}
	default:
		return "", fmt.Errorf("smn: unsupported message type %q", typ)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v, ok := fields[k].(string)
		if !ok || (k == "subject" && v == "") {
			continue
		}
		b.WriteString(k)
		b.WriteByte('\n')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// signSMNMessage computes the base64-encoded SHA256withRSA signature over the
// canonical string to sign for fields.
func signSMNMessage(key *rsa.PrivateKey, fields map[string]any) (string, error) {
	sts, err := stringToSign(fields)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(sts))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("smn: sign message: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func parseCertID(certID string) (region string, ok bool) {
	if !strings.HasPrefix(certID, "SMN_") || !strings.HasSuffix(certID, ".pem") {
		return "", false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(certID, "SMN_"), ".pem")
	idx := strings.LastIndexByte(rest, '_')
	if idx <= 0 {
		return "", false
	}
	region = rest[:idx]
	uuidStr := rest[idx+1:]
	if !certUUIDRE.MatchString(uuidStr) {
		return "", false
	}
	return region, true
}

func (s *Service) handleDownloadCert(w http.ResponseWriter, r *http.Request, _ Tenant) error {
	certID := chi.URLParam(r, "certificate_id")
	region, ok := parseCertID(certID)
	if !ok {
		return errNotFound("certificate not found")
	}
	rec, err := s.signingKeys(region).Get(r.Context(), certID)
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound("certificate not found")
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, rec.CertPEM)
	}
	return nil
}
