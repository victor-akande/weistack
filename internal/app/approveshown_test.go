package app

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The answer has the hash of the details byte for byte as they came, and
// when the server refuses it, the person reads why and what to do. That the
// server refuses is TestAnAnswerCountsOnlyForWhatWasShown's.
func TestAnswerHasTheHashOfWhatWasReceived(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(waitingApproval())
	if err != nil {
		t.Fatal(err)
	}
	// As no encoder of ours would write it.
	details := strings.Replace(string(raw), `"method":"DELETE"`, `"method" :  "\u0044ELETE"`, 1)
	if details == string(raw) {
		t.Fatal("the details have no method")
	}
	const why = "nothing was decided, and the call still waits"
	for _, flags := range [][]string{nil, {"-output", "json"}, {"-deny"}} {
		var sent []string
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, details)
				return
			}
			var b struct{ Shown string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			sent = append(sent, b.Shown)
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error_code":"WeiStack.0409","error_msg":"`+why+`"}`)
		})
		args := append(append([]string{"approve", "ap-test"}, flags...), against(t, h)...)
		code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), args...)
		if len(sent) != 1 || sent[0] != shownHash(details) {
			t.Errorf("%v sent %q, want %s once", flags, sent, shownHash(details))
		}
		if code != exitAPI || !strings.Contains(errOut, why) || strings.Contains(out, "Approved.") || strings.Contains(out, "Denied.") {
			t.Errorf("%v: exit %d, %q, %q", flags, code, out, errOut)
		}
	}
}

// Without an answer to read there is nothing to decide on.
func TestApproveWithAnEmptyAnswer(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"", " \n", "null"} {
		for _, flags := range [][]string{nil, {"-deny"}} {
			posts := 0
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					posts++
				}
				_, _ = io.WriteString(w, body)
			})
			args := append(append([]string{"approve", "ap-test"}, flags...), against(t, h)...)
			code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), args...)
			if code != exitData || posts != 0 || out != "" || !strings.Contains(errOut, "the answer was empty") || strings.Contains(errOut, "version") {
				t.Errorf("%q, %v: exit %d, %d answers sent, %q, %q", body, flags, code, posts, out, errOut)
			}
		}
	}
}
