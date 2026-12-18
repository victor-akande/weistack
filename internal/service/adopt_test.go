package service

import (
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"reflect"
	"testing"
)

func gitShowExampleUnit(t *testing.T, commit string) []byte {
	t.Helper()
	cmd := exec.Command("git", "show", commit+":examples/web-app/weistack.service")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git show %s:examples/web-app/weistack.service failed: %v", commit, err)
	}
	return out
}

func TestExampleHashesMatchHistory(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		commit string
		want   string
	}{
		{name: "v0.3.0-to-v0.6.2", commit: "ced1479", want: ExampleHashV03ToV06},
		{name: "pr242-main", commit: "5bad5a2", want: ExampleHashPR242},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := gitShowExampleUnit(t, tc.commit)
			sum := sha256.Sum256(data)
			got := hex.EncodeToString(sum[:])
			if got != tc.want {
				t.Errorf("SHA-256 of %s:examples/web-app/weistack.service = %s, want %s", tc.commit, got, tc.want)
			}
			if !IsPublishedExample(data) {
				t.Errorf("IsPublishedExample(%s) = false, want true", tc.commit)
			}
		})
	}

	if IsPublishedExample([]byte("[Unit]\nDescription=custom\n")) {
		t.Error("IsPublishedExample(custom) = true, want false")
	}
}

func TestExtractExampleExtras(t *testing.T) {
	t.Parallel()

	for _, commit := range []string{"ced1479", "5bad5a2"} {
		t.Run(commit, func(t *testing.T) {
			data := gitShowExampleUnit(t, commit)
			got, err := ExtractExampleExtras(data)
			if err != nil {
				t.Fatalf("ExtractExampleExtras(%s) error: %v", commit, err)
			}
			want := []string{"-lan"}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("ExtractExampleExtras(%s) = %v, want %v", commit, got, want)
			}
		})
	}

	t.Run("custom-continuation-and-fixed-forms", func(t *testing.T) {
		unit := []byte(`[Service]
ExecStart=/usr/local/bin/weistack --persist=true -iam enforce -lan \
    # comment inside continuation
    -data-dir=/var/lib/weistack/data -tls-dir /var/lib/weistack/tls \
    -log-format=json -proxy-passthrough none -port=9090
`)
		got, err := ExtractExampleExtras(unit)
		if err != nil {
			t.Fatalf("ExtractExampleExtras() error: %v", err)
		}
		want := []string{"-lan", "-port=9090"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ExtractExampleExtras() = %v, want %v", got, want)
		}
	})

	t.Run("missing-execstart", func(t *testing.T) {
		if _, err := ExtractExampleExtras([]byte("[Unit]\nDescription=no exec\n")); err == nil {
			t.Error("ExtractExampleExtras() succeeded without ExecStart=")
		}
	})
}
