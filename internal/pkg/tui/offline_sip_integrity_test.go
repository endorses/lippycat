//go:build tui || all

package tui

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type offlineIntegritySG struct {
	data []byte
	dir  reassembly.TCPFlowDirection
	skip int
}

func (s offlineIntegritySG) Lengths() (int, int) { return len(s.data), 0 }
func (s offlineIntegritySG) Fetch(n int) []byte  { return s.data[:n] }
func (s offlineIntegritySG) KeepFrom(int)        {}
func (s offlineIntegritySG) CaptureInfo(int) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}
}
func (s offlineIntegritySG) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return s.dir, false, false, s.skip
}
func (s offlineIntegritySG) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }

func TestOfflineSIPConflictFencesBothDirectionsAndNewGenerationRecovers(t *testing.T) {
	handler := NewTUISIPHandler(NewCallTracker(), nil)
	defer handler.Close()
	f := newOfflineSIPFactory(handler)
	s := f.New(gopacket.Flow{}, gopacket.Flow{}, nil, nil).(*offlineSIPStream)
	for _, dir := range []reassembly.TCPFlowDirection{reassembly.TCPDirClientToServer, reassembly.TCPDirServerToClient} {
		s.ReassembledSG(offlineIntegritySG{data: []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: incomplete"), dir: dir, skip: -1}, nil)
	}
	require.Positive(t, f.buffered)
	s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	require.Zero(t, f.buffered)
	require.Equal(t, uint64(1), f.IntegrityFaults())
	require.NoError(t, f.Err())
	message := []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: new-generation\r\nContent-Length: 0\r\n\r\n")
	for _, dir := range []reassembly.TCPFlowDirection{reassembly.TCPDirClientToServer, reassembly.TCPDirServerToClient} {
		s.ReassembledSG(offlineIntegritySG{data: message, dir: dir}, nil)
	}
	require.Nil(t, f.LastEvent)
	start := false
	require.False(t, s.Accept(nil, gopacket.CaptureInfo{}, reassembly.TCPDirClientToServer, 0, &start, nil))
	s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	require.Equal(t, uint64(1), f.IntegrityFaults())
	require.True(t, s.ReassemblyComplete(nil))
	require.True(t, s.ReassemblyComplete(nil))
	require.Zero(t, f.streams)
	fresh := f.New(gopacket.Flow{}, gopacket.Flow{}, nil, nil).(*offlineSIPStream)
	fresh.ReassembledSG(offlineIntegritySG{data: message, skip: -1}, nil)
	require.NotNil(t, f.LastEvent)
	require.Equal(t, "new-generation", f.LastEvent.CallID)
	fresh.ReassemblyComplete(nil)
	require.Zero(t, f.buffered)
	require.Zero(t, f.streams)
}

func TestOfflineSIPGapStillRecoversAtValidatedMessageBoundary(t *testing.T) {
	handler := NewTUISIPHandler(NewCallTracker(), nil)
	defer handler.Close()
	f := newOfflineSIPFactory(handler)
	s := f.New(gopacket.Flow{}, gopacket.Flow{}, nil, nil).(*offlineSIPStream)
	s.ReassembledSG(offlineIntegritySG{data: []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: partial"), skip: -1}, nil)
	s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.SequenceGap, MissingBytes: 7})
	s.ReassembledSG(offlineIntegritySG{data: []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: recovered\r\nContent-Length: 0\r\n\r\n"), skip: 7}, nil)
	require.NotNil(t, f.LastEvent)
	require.Equal(t, "recovered", f.LastEvent.CallID)
	require.Zero(t, f.IntegrityFaults())
	require.NoError(t, f.Err())
	s.ReassemblyComplete(nil)
}

func TestOfflineSIPNativeRetainedConflictCannotResumeUntilFreshSYN(t *testing.T) {
	handler := NewTUISIPHandler(NewCallTracker(), nil)
	defer handler.Close()
	f := newOfflineSIPFactory(handler)
	engine := pipeline.NewReassemblyEngine(f, pipeline.DefaultReassemblyConfig())
	defer func() { require.NoError(t, engine.Close()) }()
	at := time.Unix(100, 0)
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 100, []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: partial"), at)))
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 500, []byte("retained queued bytes"), at)))
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 501, []byte("CONFLICT"), at)))
	require.Equal(t, uint64(1), f.IntegrityFaults())
	require.Zero(t, f.buffered)
	message := []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: fresh\r\nContent-Length: 0\r\n\r\n")
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 600, message, at)))
	require.Nil(t, f.LastEvent)
	syn := offlineSIPPacket(t, 5000, nil, at.Add(time.Second))
	syn.Packet().TransportLayer().(*layers.TCP).SYN = true
	syn.Packet().TransportLayer().(*layers.TCP).ACK = false
	require.NoError(t, engine.Assemble(syn))
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 5001, message, at.Add(time.Second))))
	require.NotNil(t, f.LastEvent)
	require.Equal(t, "fresh", f.LastEvent.CallID)
	require.Equal(t, uint64(1), f.IntegrityFaults())
}
