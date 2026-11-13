//go:build hunter || all

package hunt

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type hunterFileForwarder struct {
	mu       sync.Mutex
	ids      []string
	payloads [][]byte
}

func (*hunterFileForwarder) IsOfflineCapture() bool { return true }
func (f *hunterFileForwarder) ForwardPacketWithMetadata(packet gopacket.Packet, metadata *data.PacketMetadata, _ string, _ layers.LinkType) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = append(f.ids, metadata.GetSip().GetCallId())
	f.payloads = append(f.payloads, bytes.Clone(packet.TransportLayer().LayerPayload()))
	return nil
}

type hunterFileMatch struct{}

func (hunterFileMatch) MatchPacket(packet gopacket.Packet) bool {
	return packet != nil && packet.TransportLayer() != nil && bytes.Contains(packet.TransportLayer().LayerPayload(), []byte("sip:alice@"))
}
func (m hunterFileMatch) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	if m.MatchPacket(packet) {
		return true, []string{"selected-user"}
	}
	return false, nil
}

func hunterFileObservation(t *testing.T, info capture.PacketInfo, facts observationscope.Facts, index int) capture.PacketInfo {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	info.ObservationScope = scope
	info.SourcePath = facts.InputFile
	info.SourceIndex = facts.FileArgumentIndex
	info.SourceSequence = uint64(index)
	info.ObservationTime = time.Unix(1700000000, int64(index)*int64(time.Millisecond))
	info.ObservationTimeKnown = true
	info.Packet.Metadata().Timestamp = info.ObservationTime
	capture.StampObservationScope(info.Packet, scope)
	return info
}

func TestHunterCaptureOwnerFileSelectionAndMediaStayPhysical(t *testing.T) {
	left := observationscope.Facts{InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
	for _, change := range []string{"path", "argument", "section", "interface", "unknown-interface", "domain"} {
		for _, tcp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tcp-%t", change, tcp), func(t *testing.T) {
				right := left
				switch change {
				case "path":
					right.InputFile = "other.pcapng"
				case "argument":
					right.FileArgumentIndex = 1
				case "section":
					right.FileSectionID = 1
				case "interface":
					right.FileInterfaceID = 1
				case "unknown-interface":
					right.FileInterfaceIDKnown = false
				case "domain":
					right.ObservationDomainKnown = true
				}
				forwarder := &hunterFileForwarder{}
				owner := testCaptureOwner(t, t.Context(), forwarder)
				owner.SetApplicationFilter(hunterFileMatch{})
				// A public Call-ID may resemble an internal namespace. It remains
				// original metadata, independently of private file ownership.
				const callID = "lc-call:v1:replay.scope.shared"
				message := func(user string) []byte {
					body := retirementSDP("192.0.2.1", 10000)
					return []byte(fmt.Sprintf("INVITE sip:bob@example.test SIP/2.0\r\nFrom: <sip:%s@example.test>;tag=a\r\nTo: <sip:bob@example.test>;tag=b\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", user, callID, len(body), body))
				}
				selected := message("alice")
				unselected := message("carol")
				feedSIP := func(payload []byte, facts observationscope.Facts, index int) {
					info := admissionUDPPacket(t, "display0", payload)
					if tcp {
						seq := uint32(1)
						if index == 5 {
							seq += uint32(len(unselected))
						}
						info = retirementTCPPacket(t, seq, payload)
					}
					owner.ProcessPacket(hunterFileObservation(t, info, facts, index))
					require.NoError(t, owner.assembler.DrainCapture(t.Context()))
					require.NoError(t, owner.DrainSIP(t.Context()))
				}
				feedSIP(selected, left, 1)
				owner.ProcessPacket(hunterFileObservation(t, retirementRTPPacket(t), left, 2))
				// The same endpoints and Call-ID in another physical context must
				// inherit neither the first file's selection nor its media owner.
				owner.ProcessPacket(hunterFileObservation(t, retirementRTPPacket(t), right, 3))
				feedSIP(unselected, right, 4)
				feedSIP(selected, right, 5)
				owner.ProcessPacket(hunterFileObservation(t, retirementRTPPacket(t), right, 6))
				require.NoError(t, owner.FinishCapture(t.Context()))
				forwarder.mu.Lock()
				defer forwarder.mu.Unlock()
				require.Equal(t, []string{callID, callID, callID, callID}, forwarder.ids)
				require.Len(t, forwarder.payloads, 4)
				for _, payload := range forwarder.payloads {
					require.NotEqual(t, unselected, payload, "a sibling cannot borrow a selected Call-ID")
				}
			})
		}
	}
}
