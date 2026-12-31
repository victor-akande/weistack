package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/victor-akande/weistack/internal/core/adoption"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/config"
)

const obsUsage = "usage: weistack obs adopt -dry-run [BUCKET...] [flags]\n" +
	"       weistack obs adopt BUCKET... [flags]\n" +
	"       weistack obs adopt -all [flags]\n" +
	"  gives the primary account the buckets made without a key, or with a key WeiStack\n" +
	"  does not know, which nobody reaches under -iam=enforce; -dry-run lists every such\n" +
	"  bucket, and why one cannot be adopted, in both modes"

// obsCommand is weistack obs adopt (#300): it asks the admin API of a
// running WeiStack, signed with the administrator's keys.
func obsCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, obsUsage)
		}
		return nil
	}
	var all, dryRun bool
	rest, err := agentFlags{bools: map[string]*bool{"all": &all, "dry-run": &dryRun}}.take(args)
	if err != nil {
		return usageError(err)
	}
	cfg, pos, help, err := loadConfigArgs(rest, env)
	if help || err != nil {
		return err
	}
	if len(pos) == 0 || pos[0] != "adopt" {
		return usageError(errors.New(obsUsage))
	}
	names := pos[1:]
	switch {
	case all && len(names) > 0:
		return usageError(errors.New("give bucket names or -all, not both"))
	case !all && len(names) == 0 && !dryRun:
		return usageError(errors.New(obsUsage))
	}
	body, err := json.Marshal(struct {
		Buckets []string `json:"buckets,omitempty"`
		All     bool     `json:"all,omitempty"`
		DryRun  bool     `json:"dry_run,omitempty"`
	}{names, len(names) == 0, dryRun})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	const path = adminPrefixPath + "/obs/adopt"
	res, err := adminRequest(ctx, cfg, env, http.MethodPost, path, string(body))
	if err != nil {
		return fmt.Errorf("obs adopt: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return fmt.Errorf("obs adopt: reading the response: %w", err)
	}
	if res.StatusCode/100 != 2 {
		return apiError(res.StatusCode, raw, res.Header.Get(apierr.HintHeader),
			fmt.Errorf("obs adopt: POST %s returned %s: %s", path, res.Status, bytes.TrimSpace(raw)))
	}
	var out struct {
		DryRun    bool              `json:"dry_run"`
		AccountID string            `json:"account_id"`
		Buckets   []adoption.Bucket `json:"buckets"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("obs adopt: decoding the response: %w", err)
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, out)
	}
	if out.DryRun {
		return printAdoptionPreview(env.Stdout, out.AccountID, out.Buckets)
	}
	if len(out.Buckets) == 0 {
		fmt.Fprintln(env.Stdout, "no buckets to adopt")
		return nil
	}
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "BUCKET\tMADE BY\tREGION\tCREATED")
	for _, b := range out.Buckets {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", b.Name, printable(b.Owner), b.Region, b.Created.UTC().Format(time.RFC3339))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "adopted %d for account %s\n", len(out.Buckets), out.AccountID)
	return nil
}

// printAdoptionPreview prints a dry run: every bucket, and why it would
// or would not be adopted.
func printAdoptionPreview(w io.Writer, account string, buckets []adoption.Bucket) error {
	if len(buckets) == 0 {
		fmt.Fprintln(w, "dry run: every bucket was made by an account")
		return nil
	}
	n := 0
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "BUCKET\tSTATUS\tMADE BY\tREASON")
	for _, b := range buckets {
		if b.Status == adoption.WouldAdopt {
			n++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(b.Name), b.Status, cmp.Or(printable(b.Owner), "-"), b.Reason)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(w, "dry run: %d of %d can be adopted for account %s; nothing changed\n", n, len(buckets), account)
	return nil
}

// printable returns s, quoted if a terminal could act on it: an unknown
// key is whatever text a client sent.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}
