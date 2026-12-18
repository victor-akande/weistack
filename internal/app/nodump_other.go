//go:build unix && !linux && !darwin

package app

func noDump() error {
	return nil
}
