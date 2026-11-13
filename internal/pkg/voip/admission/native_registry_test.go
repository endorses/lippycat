package admission

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func TestNativeBridgePrivateOwnersPreserveRawCallsAndSharedEndpointCustody(t *testing.T) {
	for _, mode := range []NativeCorrelationMode{NativeCorrelationHunter, NativeCorrelationTap} {
		t.Run(map[NativeCorrelationMode]string{NativeCorrelationHunter: "hunter", NativeCorrelationTap: "tap"}[mode], func(t *testing.T) {
			cfg := mediaadmission.DefaultConfig()
			cfg.Enabled = true
			maps := &backend{keys: make(map[mediaadmission.EndpointKey]bool)}
			controller, err := mediaadmission.NewController(t.Context(), cfg, maps)
			require.NoError(t, err)
			metadata, err := mediaadmission.NewMetadataStore(cfg)
			require.NoError(t, err)
			registry := callregistry.New(callregistry.Config{MaxCalls: cfg.OwnerCapacity, MaxEndpointsPerCall: cfg.MaxEndpointsPerOwner, MaxEndpointAssociations: cfg.EndpointCapacity})
			bridge, err := New(Config{NativeCorrelation: mode, Limits: cfg, Registry: registry, Controller: controller, Metadata: metadata})
			require.NoError(t, err)
			t.Cleanup(func() {
				registry.Close()
				require.NoError(t, bridge.Close())
				require.NoError(t, controller.Close(context.Background()))
			})
			prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
			require.NoError(t, err)
			var messages []pipeline.SIPResult
			var ids []string
			for _, epoch := range []string{"first", "second"} {
				scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: epoch, InterfaceName: "eth0", EncapsulationKnown: true})
				require.NoError(t, err)
				message := offer("same-original")
				message.Packet.Source.ObservationScope = scope
				message.Packet.Source.NativeEncapsulationScope = prefix
				key, err := captureadapter.LiveCorrelationKey(message.Packet)
				require.NoError(t, err)
				id := voipprocessor.NativeCallKey(message.CallID, key)
				require.True(t, registry.UpsertKey(id, callregistry.Call{CallID: message.CallID, CorrelationKey: key, Created: time.Now()}))
				require.NoError(t, bridge.ObserveValidatedReceipt(&message))
				require.NoError(t, bridge.Selected(message))
				require.Equal(t, "same-original", message.CallID, "private projection cannot mutate caller SIP identity")
				call, ok := registry.Call(id)
				require.True(t, ok)
				require.Equal(t, message.CallID, call.CallID)
				require.Equal(t, key, call.CorrelationKey)
				snapshot, ok := registry.EndpointSnapshot(id)
				require.True(t, ok)
				require.Len(t, snapshot.Endpoints, 2)
				messages = append(messages, message)
				ids = append(ids, id)
			}
			for _, state := range bridge.selected {
				require.Equal(t, "same-original", state.owner.Label, "public diagnostic owner labels preserve original Call-ID")
			}
			require.Equal(t, 2, bridge.Stats().SelectedLifetimes)
			require.Equal(t, 2, maps.count(), "shared physical candidates retain existing endpoint owner reference counts")
			registry.Remove(ids[0], callregistry.EndCompleted)
			require.Equal(t, 1, bridge.Stats().SelectedLifetimes)
			require.Equal(t, 2, maps.count(), "retiring old epoch cannot remove active sibling candidates")
			require.Error(t, bridge.Selected(messages[0]), "retired receipt cannot authorize another epoch")
			registry.Remove(ids[1], callregistry.EndCompleted)
			require.Zero(t, maps.count())
			require.Zero(t, bridge.Stats().SelectedLifetimes)
		})
	}
}
