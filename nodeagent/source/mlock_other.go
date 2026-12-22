//go:build !linux

package source

import "errors"

func mlockall() error { return errors.New("mlockall is linux only") }
