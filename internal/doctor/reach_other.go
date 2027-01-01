//go:build !linux && !darwin

package doctor

import "errors"

func (hostReach) Writable(string) error { return errors.ErrUnsupported }
