//go:build hunter || all

package connection

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func TestRegistrationChecksPacketViewSelectionBeforePublication(t *testing.T) {
	for _, profile := range []uint32{0, 1, 2, math.MaxUint32} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			client.response.PacketViewProfile = profile
			err := m.register()
			require.Equal(t, packetwire.OriginalPacketViewProfile, client.request.PacketViewProfile)
			if profile > 1 {
				require.ErrorIs(t, err, packetwire.ErrInvalidPacketViewProfile)
				require.Nil(t, m.registration)
				require.Zero(t, m.filterManager.GetFilterCount())
				return
			}
			require.NoError(t, err)
			require.Equal(t, profile, m.registration.PacketViewProfile)
		})
	}
}
func TestPacketViewReadinessMatchesExactRegistration(t *testing.T) {
	for _, registration := range []uint32{0, 1} {
		for _, ready := range []uint32{0, 1, 2} {
			t.Run(fmt.Sprintf("%d/%d", registration, ready), func(t *testing.T) {
				m, _ := newLegacyProcessorManager("packets", false)
				m.connCtx = t.Context()
				m.registration = &management.RegistrationResponse{PacketViewProfile: registration}
				sink := &widthProbeStream{control: &data.StreamControl{PacketViewProfile: ready}}
				m.dataClient = &widthProbeClient{stream: sink}
				err := m.startStreaming()
				if registration != ready {
					require.Error(t, err)
					require.Nil(t, m.firstControl)
					return
				}
				require.NoError(t, err)
				require.Equal(t, ready, packetwire.PeerPacketViewProfile(m.stream))
				sink.control = &data.StreamControl{PacketViewProfile: 1}
				_, err = m.stream.Recv()
				require.Error(t, err)
			})
		}
	}
}
