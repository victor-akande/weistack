//go:build linux

package service

import (
	"fmt"
	"os"
)

func listMounts() ([]Mount, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("reading /proc/self/mountinfo: %w", err)
	}
	return parseMountinfo(data), nil
}
