package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/mcp"
	"github.com/victor-akande/weistack/internal/version"
)

const mcpUsage = "usage: weistack mcp NAME [-agent-file FILE] [-agents-dir DIR] [-use-lan]\n" +
	"  serves the Model Context Protocol on stdin and stdout, as the agent NAME made with weistack agent create\n" +
	"  -agent-file FILE  the agent's file (default: NAME.json in -agents-dir)\n" +
	"  -use-lan          call WeiStack's -lan endpoint (HTTPS) instead of its local one"

// mcpSetup bounds checking WeiStack and starting the first session.
const mcpSetup = 30 * time.Second

// mcpRun serves s; a variable, so tests can talk to it in memory.
var mcpRun = func(ctx context.Context, s *mcp.Server) error { return s.Run(ctx) }

// mcpCommand is weistack mcp NAME. It reads only the agent file: never
// the data directory, the TLS directory's keys or the administrator's.
func mcpCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, mcpUsage)
		}
		return nil
	}
	var file, dirFlag string
	var useLAN bool
	f := agentFlags{
		values: map[string]*string{"agent-file": &file, "agents-dir": &dirFlag},
		bools:  map[string]*bool{"use-lan": &useLAN},
	}
	rest, err := f.take(args)
	if err != nil {
		return usageError(err)
	}
	cfg, pos, help, err := loadConfigArgs(rest, env)
	if help || err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError(errors.New(mcpUsage))
	}
	if err := checkAgentName(pos[0]); err != nil {
		return err
	}
	if file == "" {
		dir, err := agentsDir(cfg, env, dirFlag)
		if err != nil {
			return err
		}
		file = filepath.Join(dir, pos[0]+".json")
	}
	af, err := readAgentFile(file, pos[0])
	if err != nil {
		return err
	}
	base := af.Endpoint
	if useLAN {
		if af.LANEndpoint == "" {
			return usageError(errors.New("the agent was made without -lan: its file has no LAN endpoint"))
		}
		base = af.LANEndpoint
	}
	caller, err := mcp.NewCaller(af, base)
	if err != nil {
		return dataError(err)
	}
	setup, cancel := context.WithTimeout(ctx, mcpSetup)
	defer cancel()
	srv, err := mcp.New(setup, af, caller, version.Version)
	if errors.Is(err, mcp.ErrAcceptMode) {
		return &exitError{kind: "usage", code: exitUsage, err: err,
			hint: "start WeiStack with -iam=enforce; under accept, any key works and an agent's limits mean nothing"}
	}
	var refused *mcp.SessionError
	if errors.As(err, &refused) {
		return wrapExit("api", exitAPI, err)
	}
	if err != nil {
		return unreachableError(err)
	}
	return mcpRun(ctx, srv)
}

// readAgentFile reads the agent file at path, which must be name's.
func readAgentFile(path, name string) (agents.File, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the agent file the user names
	if errors.Is(err, fs.ErrNotExist) {
		return agents.File{}, dataError(fmt.Errorf("no agent file %s: make the agent with weistack agent create %s, or give -agent-file", path, name))
	}
	if err != nil {
		return agents.File{}, dataError(err)
	}
	var f agents.File
	if err := json.Unmarshal(raw, &f); err != nil {
		return agents.File{}, dataError(fmt.Errorf("the agent file %s: %w", path, err))
	}
	if f.Name != name {
		return agents.File{}, dataError(fmt.Errorf("the agent file %s is agent %q's, not %q's", path, f.Name, name))
	}
	return f, nil
}
