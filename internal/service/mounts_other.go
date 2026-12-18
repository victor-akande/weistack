//go:build !linux && !darwin

package service

func listMounts() ([]Mount, error) {
	return nil, &Error{Kind: KindData, Err: errUnsupportedPlatform}
}
