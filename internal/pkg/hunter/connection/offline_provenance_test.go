//go:build hunter || all

package connection

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func TestRegistrationChecksIndependentOfflineSelectionBeforePublication(t *testing.T) {
	for _, version := range []uint32{0, 1, 2, ^uint32(0)} {
		for _, view := range []uint32{0, 1} {
			t.Run(fmt.Sprintf("%d/%d", version, view), func(t *testing.T) {
				m, client := newLegacyProcessorManager("packets", false)
				client.response.OfflineProvenanceVersion = version
				client.response.PacketViewProfile = view
				err := m.register()
				require.Equal(t, packetwire.OfflineProvenanceVersion, client.request.OfflineProvenanceVersion)
				if version > 1 || version == 1 && view == 0 {
					require.Error(t, err)
					require.Nil(t, m.registration)
					require.Zero(t, m.filterManager.GetFilterCount())
					return
				}
				require.NoError(t, err)
				require.Equal(t, version, m.registration.OfflineProvenanceVersion)
			})
		}
	}
}

func TestBestEffortReadinessCannotSelectOfflineProvenance(t *testing.T) {
	for _, version := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			m, _ := newLegacyProcessorManager("packets", false)
			m.connCtx = t.Context()
			m.registration = &management.RegistrationResponse{PacketViewProfile: 1, OfflineProvenanceVersion: 1}
			sink := &widthProbeStream{control: &data.StreamControl{PacketViewProfile: 1, OfflineProvenanceVersion: version}}
			m.dataClient = &widthProbeClient{stream: sink}
			err := m.startStreaming()
			if version != 0 {
				require.Error(t, err)
				require.Nil(t, m.firstControl)
				return
			}
			require.NoError(t, err)
			require.Zero(t, packetwire.PeerOfflineProvenanceVersion(m.stream))
			sink.control = &data.StreamControl{OfflineProvenanceVersion: 1}
			_, err = m.stream.Recv()
			require.Error(t, err, "late capability cannot enable file ingress")
		})
	}
}
