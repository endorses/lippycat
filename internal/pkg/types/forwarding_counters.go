package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"google.golang.org/protobuf/proto"
)

// CloneForwardingCounters preserves unavailable and future receiver snapshots.
func CloneForwardingCounters(value *management.ForwardingCounters) *management.ForwardingCounters {
	return processorcount.CloneForwarding(value)
}

// CloneRouteStatus detaches the route and its nested forwarding observation.
func CloneRouteStatus(value *management.RouteStatus) *management.RouteStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.RouteStatus)
}

type ForwardingCountersHandler interface {
	OnForwardingCounters(counters *management.ForwardingCounters, processorAddr string)
}
