//go:build darwin

package service

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDarwinInstallEndToEndIdempotent(t *testing.T) {
	env := newFakeDarwinEnv(t)

	res1, plan, err := Install(context.Background(), env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("first Install() error: %v", err)
	}
	if plan != nil {
		t.Fatal("expected nil plan on real install")
	}
	for _, f := range res1.Files {
		if f.Change != "created" {
			t.Errorf("first install file %s change = %q, want created", f.Path, f.Change)
		}
	}

	// Second install with identical flags and binary must not bootstrap again.
	env.now = env.now.Add(time.Hour)
	env.cmds = nil
	env.provedAddrs = nil

	res2, _, err := Install(context.Background(), env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("second Install() error: %v", err)
	}
	for _, f := range res2.Files {
		if f.Change != "unchanged" {
			t.Errorf("second install file %s change = %q, want unchanged", f.Path, f.Change)
		}
	}
	if env.hasCmd("/bin/launchctl", "bootout", darwinJobTarget) {
		t.Errorf("unexpected bootout on unchanged install, got cmds: %+v", env.cmds)
	}
	if env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
		t.Errorf("unexpected bootstrap on unchanged install, got cmds: %+v", env.cmds)
	}
	if !reflect.DeepEqual(env.provedAddrs, []string{"127.0.0.1:8780", "[::1]:8780"}) {
		t.Errorf("proved addrs = %v, want [127.0.0.1:8780 [::1]:8780]", env.provedAddrs)
	}
}

func TestDarwinInstallEndToEndChangedPlist(t *testing.T) {
	env := newFakeDarwinEnv(t)

	if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
		t.Fatalf("first Install() error: %v", err)
	}

	env.now = env.now.Add(time.Hour)
	env.cmds = nil
	env.provedAddrs = nil
	env.bootoutPollsLeft = 2

	res2, _, err := Install(context.Background(), env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("second Install() with changed plist error: %v", err)
	}
	for _, f := range res2.Files {
		if f.Change != "updated" {
			t.Errorf("file %s change = %q, want updated", f.Path, f.Change)
		}
	}

	wantSubcmds := []string{"print", "bootout", "print", "print", "print", "enable", "bootstrap"}
	var gotSubcmds []string
	for _, c := range env.cmds {
		if c.Path == "/bin/launchctl" && len(c.Args) > 0 {
			gotSubcmds = append(gotSubcmds, c.Args[0])
		}
	}
	if !slices.Equal(gotSubcmds, wantSubcmds) {
		t.Errorf("launchctl subcommand sequence = %v, want %v", gotSubcmds, wantSubcmds)
	}
}

func TestDarwinInstallEndToEndBootoutTimeout(t *testing.T) {
	env := newFakeDarwinEnv(t)

	if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
		t.Fatalf("first Install() error: %v", err)
	}

	env.cmds = nil
	env.provedAddrs = nil
	env.bootoutStuck = true

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	_, _, err := Install(ctx, env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err == nil {
		t.Fatal("expected Install() to fail when bootout times out")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindInternal {
		t.Fatalf("err = %T (%v), want *Error KindInternal", err, err)
	}
	if !strings.Contains(se.Hint, darwinLogPath) {
		t.Errorf("Hint = %q, want mention of %s", se.Hint, darwinLogPath)
	}
	if env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
		t.Errorf("bootstrap must not run after bootout timeout, got cmds: %+v", env.cmds)
	}
}
