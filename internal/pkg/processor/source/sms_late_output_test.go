package source

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
)

func lateSMSPayload(kind string, sequence int, reference byte) []byte {
	if kind == "response" {
		return []byte(fmt.Sprintf("SIP/2.0 200 OK\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>;tag=bob\r\nCall-ID: second\r\nCSeq: %d MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-second\r\nContent-Length: 0\r\n\r\n", sequence))
	}
	body := []byte{3, reference}
	if kind == "RP-ERROR" {
		body = []byte{5, reference, 1, 1}
	}
	header := fmt.Sprintf("MESSAGE sip:alice@example.test SIP/2.0\r\nFrom: <sip:bob@example.test>;tag=bob\r\nTo: <sip:alice@example.test>\r\nCall-ID: standalone\r\nCSeq: %d MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-late-%d\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Length: %d\r\n\r\n", sequence, sequence, len(body))
	return append([]byte(header), body...)
}

func TestNativeLateSMSUsesOriginalMultipartAuthority(t *testing.T) {
	for _, kind := range []string{"response", "RP-ACK", "RP-ERROR"} {
		for _, state := range []string{"drain after publication", "withdraw before late input", "withdraw after late publication", "expiry after late publication", "abort after publication", "uncorrelated"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				s := queuedSelectionSource(t)
				s.config.BatchSize = 1
				now := time.Unix(1600, 0)
				require.NoError(t, s.SetObservationClock(observationclock.NewLive(func() time.Time { return now })))
				owner := sipretention.New(8<<20, 8<<20)
				require.NoError(t, s.SetSIPRetention(owner))
				require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}}))
				f := &multipartSelectionFilter{queuedSelectionFilter: queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}, "standalone": {3}}}, publication: 1}
				s.SetApplicationFilter(f)
				for i, id := range []string{"first", "second"} {
					p := smsSourcePacket(t, id, []string{"hel", "lo"}[i], uint8(i+1))
					s.processCapturedPacket(smsSourceInfo(p), nil)
				}
				for range 2 {
					select {
					case b := <-s.Batches():
						b.RunBeforeProcess()
						require.Len(t, b.Envelopes, 1)
						b.RunAfterProcess()
					default:
						t.Fatal("complete original SMS group was not released")
					}
				}
				withdraw := func() { delete(f.active, "first"); f.publication++ }
				if state == "withdraw before late input" {
					withdraw()
				}
				sequence, ref := 1, byte(3)
				if state == "uncorrelated" {
					sequence, ref = 7, 99
				}
				packet := sourcePolicyPacket(t, lateSMSPayload(kind, sequence, ref), 5060)
				s.processCapturedPacket(packet, nil)
				if state == "uncorrelated" || state == "withdraw before late input" {
					require.Empty(t, s.Batches())
				} else {
					select {
					case b := <-s.Batches():
						switch state {
						case "drain after publication":
							s.retireSMS(true)
						case "abort after publication":
							s.closeSMS()
						case "withdraw after late publication":
							withdraw()
						case "expiry after late publication":
							now = now.Add(time.Minute)
						}
						b.RunBeforeProcess()
						wire, err := b.ToProtoBatchE()
						require.NoError(t, err)
						if state == "drain after publication" {
							require.Len(t, wire.Packets, 1)
							require.Equal(t, packet.Packet.Data(), wire.Packets[0].Data)
							sip := wire.Packets[0].GetMetadata().GetSip()
							if kind == "response" {
								require.EqualValues(t, 200, sip.GetResponseCode())
							} else {
								require.EqualValues(t, 3, sip.GetSms().GetReference())
							}
							require.Empty(t, sip.GetSms().GetAssembly().GetText())
						} else {
							require.Empty(t, wire.Packets)
						}
						b.RunAfterProcess()
					default:
						t.Fatal("current dependent was never published for its final check")
					}
				}
				s.closeSMS()
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
			})
		}
	}
}
