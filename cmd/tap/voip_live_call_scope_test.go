//go:build tap || all

package tap

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func TestTapLiveTCPRegistryMatchesInjectedPhysicalOwner(t *testing.T) {
	for _, mirror := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit-mirror-%t", mirror), func(t *testing.T) {
			owner := sipretention.New(0, 0)
			config := voipprocessor.DefaultConfig()
			config.LiveCorrelationIsolation = true
			config.SIPRetention = owner
			config.ApplicationFilter = tapAdmissionFilter{}
			streams := *voip.GetConfig()
			streams.SIPRetention = owner
			routing, err := newTapVoIPRouting(config, streams, 1, nil, time.Hour, []string{"eth0", "eth1"})
			require.NoError(t, err)
			defer func() {
				routing.Close()
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
			}()
			routing.Start(t.Context())
			for i, iface := range []string{"eth0", "eth1"} {
				message := []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nVia: SIP/2.0/TCP a;branch=z9hG4bK-%d\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original-live\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", i))
				info := tapTCPPacket(t, iface, 100, message, time.Unix(100, 0))
				info.SourcePath = ""
				info.Provenance = nil
				info.ObservationScope, err = observationscope.New(observationscope.Facts{NodeID: "tap", ProducerSessionID: "source", CaptureEpoch: "activation", InterfaceName: iface, ObservationDomainKnown: mirror, EncapsulationKnown: true})
				require.NoError(t, err)
				require.True(t, routing.AssemblePacket(info))
			}
			require.NoError(t, routing.FinishCapture(t.Context()))
			count := 0
			for injected := range routing.injection {
				count++
				require.Equal(t, "original-live", injected.Metadata.GetSip().GetCallId())
				key, err := captureadapter.LiveCorrelationKey(captureadapter.FromPacketInfo(injected.PacketInfo))
				require.NoError(t, err)
				require.NotEmpty(t, key)
				require.NotEmpty(t, routing.adapter.FilterCacheKeyForScopeLifetime("original-live", injected.PacketInfo.Interface, key, injected.CallLifetime), "TCP source carrier and native registry must use the same private owner")
				if injected.ReleaseSIPResult != nil {
					injected.ReleaseSIPResult()
				}
				if injected.AfterProcess != nil {
					injected.AfterProcess()
				}
			}
			require.Equal(t, 2, count)
			want := 2
			if mirror {
				want = 1
			}
			require.Len(t, routing.adapter.ActiveCalls(), want)
		})
	}
}
