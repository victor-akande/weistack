//go:build !unix

package app

import "log/slog"

func syncDir(_ string) error {
	return nil
}

func reconcileDaemonRestore(_ string, _ *slog.Logger) error {
	return nil
}
