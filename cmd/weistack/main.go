// Command weistack runs a local emulator of core Huawei Cloud services.
//
// Usage:
//
//	weistack [flags]              run the emulator
//	weistack version [flags]      print the version
//	weistack healthcheck [flags]  exit 0 if a running emulator is healthy
//	weistack ca [flags]           print the local CA certificate
//	weistack credentials [-create] [flags]
//	                              print the administrator's keys as shell exports
//	weistack admin METHOD PATH [BODY] [flags]
//	                              call the admin API, signed as the administrator
//	weistack backup [FILE] [flags]
//	                              archive the data directory, running or not
//	weistack restore FILE [flags] unpack an archive into an empty data directory
//	weistack audit verify [flags] check the audit log's records, chain and checkpoints
//	weistack audit tail [-n 50] [-follow] [flags]
//	                              print the newest audit events
//	weistack agent create NAME -policy readonly|operator [-ttl 1h] [flags]
//	                              give an AI agent its own limited identity
//	weistack agent list|suspend|resume|revoke [NAME] [flags]
//	                              list agents, stop or restart one, or remove it
//	weistack approve ID [-deny] [flags]
//	                              approve or deny a request waiting for a person
//	weistack approvals init|status|rules ... [flags]
//	                              manage approval rules and view waiting requests
//	weistack mcp NAME [flags]     serve MCP on stdio as the agent NAME
//	weistack service install [-force] [-print] [flags] [-- SERVER FLAGS]
//	                              install or upgrade WeiStack as a system service
//	weistack service uninstall [-purge -yes] [-print] [flags]
//	                              stop and remove the WeiStack system service
//	weistack doctor [-url URL] [-output text|json] [-require checked|separated]
//	                              check isolation of a running emulator for the invoking OS user
//	weistack <command> -service   run ca, credentials, admin, approve, approvals,
//	                              backup, restore, audit or agent against the installed service
//	weistack -h                   list flags
//
// Every subcommand accepts -output json (or WEISTACK_OUTPUT=json) for
// machine-readable output.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/victor-akande/weistack/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal starts a graceful shutdown, restore default
	// handling so a second Ctrl-C terminates immediately.
	go func() {
		<-ctx.Done()
		stop()
	}()

	code := app.Main(ctx, app.Env{
		Args:   os.Args[1:],
		Getenv: os.Getenv,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
	stop()
	os.Exit(code)
}
