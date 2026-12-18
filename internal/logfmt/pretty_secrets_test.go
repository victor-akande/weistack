package logfmt

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// C-026-1: secrets embedded in free text never reach the pretty output.
func TestPrettyHidesSecretsInFreeText(t *testing.T) {
	const sk = "EgbJVg8BPn5qdUF9b3el3ZTjxdlhvc5wNMZrAsWd"
	const tok = "MIIZkQYJKoZIhvcNAQcCoIIZgjCCGX4CAQExDTALBglghkgBZQMEAgEwghfjBgkqhkiG"
	var buf bytes.Buffer
	log := slog.New(NewPrettyHandler(&buf, &Options{}))
	ctx := context.Background()
	log.InfoContext(ctx, "secret key is "+sk)
	log.ErrorContext(ctx, "vpc operation failed", "error", "token="+tok+" password=hunter2hunter2")
	log.WarnContext(ctx, "note", "detail", "sk "+sk)
	out := buf.String()
	for _, s := range []string{sk, tok, "hunter2hunter2"} {
		if strings.Contains(out, s) {
			t.Fatalf("pretty output leaked %q:\n%s", s, out)
		}
	}
}

// C-026-2: an overlong method or operation is cut, not printed in full.
func TestPrettyBoundsMethodAndOperation(t *testing.T) {
	longOp := strings.Repeat("Operation", 8)
	longMethod := strings.Repeat("M", 40)
	var buf bytes.Buffer
	log := slog.New(NewPrettyHandler(&buf, &Options{}))
	log.Info("request", "method", longMethod, "path", "/x", "operation", longOp, "status", 200, "latency", "1ms")
	out := buf.String()
	if strings.Contains(out, longOp) || strings.Contains(out, longMethod) {
		t.Fatalf("overlong fields printed in full:\n%s", out)
	}
}
