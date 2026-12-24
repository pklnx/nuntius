//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func record(context.Context, io.Writer) error { return errors.New("record needs Linux") }
