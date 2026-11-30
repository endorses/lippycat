//go:build hunter || all

package connection

import (
	"fmt"
	"slices"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func TestDNSNoticeRegistrationRequiresPeerNoticeKindBeforePolicyPublication(t *testing.T) {
	for _, acceptsNotice := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepts_notice=%t", acceptsNotice), func(t *testing.T) {
			manager, client := newLegacyProcessorManager("events", false)
			manager.config.DNSNoticesEnabled = true
			spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			forwarder, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: "hunter-a", ProducerSessionID: "fixture", EventKinds: protoadapter.SupportedKinds(false)}, spool)
			require.NoError(t, err)
			manager.SetEventForwarder(forwarder)
			response := client.response
			response.AcceptedForwardingMode = management.ForwardingMode_FORWARDING_MODE_EVENTS
			response.AcceptedEventApiMajor, response.AcceptedSemanticProfileRevision = 1, 1
			response.AcceptedEventKinds = protoadapter.SupportedKindIDs(false)
			response.Filters = []*management.Filter{{Id: "initial"}}
			notice := int32(eventsv1.EventKind_EVENT_KIND_NOTICE)
			if !acceptsNotice {
				response.AcceptedEventKinds = slices.DeleteFunc(response.AcceptedEventKinds, func(kind int32) bool { return kind == notice })
			}
			err = manager.register()
			require.NotNil(t, client.request)
			capabilities := client.request.EventForwarding
			require.NotNil(t, capabilities)
			require.Contains(t, capabilities.EventKinds, notice)
			require.Contains(t, capabilities.StatefulAnalysisFeatures, protoadapter.DNSNoticeProductionFeature)
			if !acceptsNotice {
				require.ErrorContains(t, err, fmt.Sprintf("required event kind %d was not accepted", notice))
				require.Nil(t, manager.registration)
				require.Empty(t, manager.candidateKinds)
				require.Empty(t, manager.modeReady)
				require.Zero(t, manager.filterManager.GetFilterCount())
				return
			}
			require.NoError(t, err)
			require.Contains(t, manager.candidateKinds, eventsv1.EventKind_EVENT_KIND_NOTICE)
			require.Equal(t, 1, manager.filterManager.GetFilterCount())
			select {
			case mode := <-manager.modeReady:
				require.Equal(t, management.ForwardingMode_FORWARDING_MODE_EVENTS, mode)
			default:
				t.Fatal("registration did not publish the negotiated forwarding mode")
			}
		})
	}
}
