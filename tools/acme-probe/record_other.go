//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func record(context.Context, io.Writer, bool) error { return errors.New("record needs Linux") }

func recordBridge(context.Context, io.Writer, string) error {
	return errors.New("record needs Linux")
}
