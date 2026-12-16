package controller

import (
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
)

type metrics struct {
	*telemetry.UpdateChannelMetrics
}

func newMetrics(updateChannelMetrics *telemetry.UpdateChannelMetrics) (*metrics, error) {
	return &metrics{
		updateChannelMetrics,
	}, nil
}
