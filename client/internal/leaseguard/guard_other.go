// guard_other.go|client/internal/leaseguard/guard_other.go|rev 2.0.0
//go:build !linux || android

package leaseguard

import (
	"errors"
	"time"
)

var errUnsupported = errors.New("this platform cannot enforce a managed offline policy")

type Gate struct{}

func New(string) (*Gate, error)                                         { return nil, errUnsupported }
func (*Gate) Allow(time.Time, time.Duration) error                      { return errUnsupported }
func (*Gate) AllowPeers(time.Time, time.Duration, string, []Peer) error { return errUnsupported }
func (*Gate) Suspend() error                                            { return errUnsupported }
func (*Gate) Close() error                                              { return nil }

var start = time.Now()

func Clock() (time.Duration, error) { return time.Since(start), nil }
