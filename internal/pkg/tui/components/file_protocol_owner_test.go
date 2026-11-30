//go:build tui || all

package components

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func protocolFilePacket() types.PacketDisplay {
	return types.PacketDisplay{
		NodeID: "hunter", Timestamp: time.Unix(100, 0),
		SrcIP: "192.0.2.1", SrcPort: "12345", DstIP: "192.0.2.2", DstPort: "80",
		FileFacts: &types.FilePacketFacts{
			SourceNodeID: "source", ProducerSessionID: "producer", TransportCaptureEpoch: "transport",
			CaptureEpoch: "physical", SourcePath: "same.pcapng", SourceIndex: 0,
			Context: types.FileCaptureContext{SectionID: 0, InterfaceID: 0},
		},
	}
}

func foreignFileOwners() map[string]func(*types.PacketDisplay) {
	return map[string]func(*types.PacketDisplay){
		"display node":      func(p *types.PacketDisplay) { p.NodeID = "other-hunter" },
		"source node":       func(p *types.PacketDisplay) { p.FileFacts.SourceNodeID = "other-source" },
		"producer session":  func(p *types.PacketDisplay) { p.FileFacts.ProducerSessionID = "other-producer" },
		"transport epoch":   func(p *types.PacketDisplay) { p.FileFacts.TransportCaptureEpoch = "other-transport" },
		"physical epoch":    func(p *types.PacketDisplay) { p.FileFacts.CaptureEpoch = "other-physical" },
		"unavailable epoch": func(p *types.PacketDisplay) { p.FileFacts.CaptureEpoch = "" },
		"file path":         func(p *types.PacketDisplay) { p.FileFacts.SourcePath = "second.pcapng" },
		"duplicate input":   func(p *types.PacketDisplay) { p.FileFacts.SourceIndex = 1 },
		"section":           func(p *types.PacketDisplay) { p.FileFacts.Context.SectionID = 1 },
		"interface":         func(p *types.PacketDisplay) { p.FileFacts.Context.InterfaceID = 1 },
		"live":              func(p *types.PacketDisplay) { p.FileFacts = nil },
	}
}

func fileHTTPResponse(packet types.PacketDisplay) types.PacketDisplay {
	packet.SrcIP, packet.DstIP = packet.DstIP, packet.SrcIP
	packet.SrcPort, packet.DstPort = packet.DstPort, packet.SrcPort
	packet.Timestamp = packet.Timestamp.Add(time.Second)
	packet.HTTPData = &types.HTTPMetadata{Type: "response", StatusCode: 200}
	return packet
}

func TestHTTPPresentationSeparatesFileOwnersWithIdenticalTuples(t *testing.T) {
	for name, foreign := range foreignFileOwners() {
		t.Run(name, func(t *testing.T) {
			view := NewHTTPView()
			first := protocolFilePacket()
			first.HTTPData = &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/first"}
			view.UpdateFromPacket(&first)
			other := protocolFilePacket()
			foreign(&other)
			other = fileHTTPResponse(other)
			view.UpdateFromPacket(&other)
			require.Equal(t, 2, view.Count(), "foreign response must retain its own orphan row")
			for _, request := range view.requestMap {
				if request.Path == "/first" {
					require.False(t, request.HasResponse)
				}
			}
			same := protocolFilePacket()
			// Different physical positions are observations in the same owner.
			same.FileFacts.PhysicalOrdinal, same.FileFacts.LogicalSequence = 50, 60
			same = fileHTTPResponse(same)
			view.UpdateFromPacket(&same)
			require.Equal(t, 2, view.Count())
			for _, request := range view.requestMap {
				if request.Path == "/first" {
					require.True(t, request.HasResponse)
					require.Equal(t, 200, request.StatusCode)
				}
			}
		})
	}
}

func TestEmailPresentationSeparatesFileOwnersWithoutChangingSessionIDs(t *testing.T) {
	for name, foreign := range foreignFileOwners() {
		t.Run(name, func(t *testing.T) {
			view := NewEmailView()
			first := protocolFilePacket()
			first.EmailData = &types.EmailMetadata{SessionID: "public-session", Command: "DATA", MailFrom: "first@example.test"}
			view.UpdateFromPacket(&first)
			other := protocolFilePacket()
			foreign(&other)
			other.EmailData = &types.EmailMetadata{SessionID: "public-session", IsServer: true, ServerBanner: "other"}
			view.UpdateFromPacket(&other)
			require.Equal(t, 2, view.Count())
			same := protocolFilePacket()
			same.FileFacts.PhysicalOrdinal, same.FileFacts.LogicalSequence = 70, 80
			same.EmailData = &types.EmailMetadata{SessionID: "public-session", IsServer: true}
			view.UpdateFromPacket(&same)
			require.Equal(t, 2, view.Count())
			view.PreparePresentation()
			for _, session := range view.sessions {
				require.Equal(t, "public-session", session.SessionID)
				if session.MailFrom == "first@example.test" {
					require.EqualValues(t, 1, session.MessageCount)
					require.EqualValues(t, 1, session.ResponseCount)
					require.Empty(t, session.ServerBanner)
				} else {
					require.Zero(t, session.MessageCount)
					require.Equal(t, "other", session.ServerBanner)
				}
			}
		})
	}
}

func TestEmailPresentationCannotCollideWithEncodedFileOwner(t *testing.T) {
	view := NewEmailView()
	file := protocolFilePacket()
	file.EmailData = &types.EmailMetadata{SessionID: "public-session", Command: "DATA"}
	view.UpdateFromPacket(&file)
	// A peer-supplied legacy session ID can contain any spelling of a file
	// owner's internal key. Separate namespaces must still retain both rows.
	live := types.PacketDisplay{EmailData: &types.EmailMetadata{SessionID: filePresentationKey(&file, file.EmailData.SessionID), IsServer: true}}
	view.UpdateFromPacket(&live)
	require.Equal(t, 2, view.Count())
}

func TestFileProtocolPresentationKeepsSelectionAcrossIdenticalPublicIDs(t *testing.T) {
	http := NewHTTPView()
	first := protocolFilePacket()
	first.HTTPData = &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/first"}
	second := protocolFilePacket()
	second.FileFacts.SourceIndex = 1
	second.Timestamp = time.Unix(110, 0)
	second.HTTPData = &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/second"}
	http.UpdateFromPacket(&first)
	http.UpdateFromPacket(&second)
	http.PreparePresentation()
	http.SelectPrevious()
	http.SelectNext()
	require.Equal(t, "/second", http.GetSelected().Path)
	third := protocolFilePacket()
	third.FileFacts.SourceIndex = 2
	third.Timestamp = time.Unix(90, 0)
	third.HTTPData = &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/third"}
	http.UpdateFromPacket(&third)
	http.PreparePresentation()
	require.Equal(t, "/second", http.GetSelected().Path)

	email := NewEmailView()
	first.EmailData = &types.EmailMetadata{SessionID: "same-session", MailFrom: "first@example.test"}
	second.EmailData = &types.EmailMetadata{SessionID: "same-session", MailFrom: "second@example.test"}
	email.UpdateFromPacket(&first)
	email.UpdateFromPacket(&second)
	email.PreparePresentation()
	require.Equal(t, "second@example.test", email.GetSelected().MailFrom)
	first.Timestamp = time.Unix(120, 0)
	email.UpdateFromPacket(&first)
	email.PreparePresentation()
	require.Equal(t, "second@example.test", email.GetSelected().MailFrom)
}
