// observer_release.go|management/internals/modules/mcpapi/observer_release.go|rev 4.2.0
//go:build !mcpdiagnostics

package mcpapi

import "time"

// No timing output, counters or observer state in ordinary builds.
type observerTrace struct{}

func beginTrace(string, time.Time, time.Time) *observerTrace { return nil }
func (*observerTrace) phase(string)                          {}
func (*observerTrace) finish(bool)                           {}
