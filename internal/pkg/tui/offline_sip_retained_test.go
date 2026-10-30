//go:build tui || all

package tui

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

var _ reassembly.StreamRetainedOverlapChecker = (*offlineSIPStream)(nil)

func retainedSIPMessage(call string) []byte {
	return []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: " + call + "\r\nContent-Length: 0\r\n\r\n")
}

func TestOfflineSIPRetainedIdenticalTailReleaseAndFreshSYN(t *testing.T) {
	handler := NewTUISIPHandler(NewCallTracker(), nil)
	defer handler.Close()
	factory := newOfflineSIPFactory(handler)
	var calls []string
	factory.OnEvent = func(_ offline.PacketID, e sharedsip.Event) error { calls = append(calls, e.CallID); return nil }
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	defer func() { require.NoError(t, engine.Close()) }()
	at := time.Unix(100, 0)
	message := retainedSIPMessage("first")
	split := len(message) - 8
	start := uint32(0xfffffffe)
	syn := offlineSIPPacket(t, start-1, message[:split], at)
	syn.Packet().TransportLayer().(*layers.TCP).SYN = true
	syn.Packet().TransportLayer().(*layers.TCP).ACK = false
	require.NoError(t, engine.Assemble(syn))
	require.Equal(t, split, factory.buffered)
	// Identical retained prefix can arrive again together with the new tail.
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, start+uint32(split-5), message[split-5:], at)))
	require.Equal(t, []string{"first"}, calls)
	require.Zero(t, factory.buffered)
	old := append([]byte(nil), message...)
	old[0] ^= 1
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, start, old, at)))
	require.Zero(t, factory.IntegrityFaults(), "emitted message is no longer comparison history")
	next := start + uint32(len(message))
	partial := retainedSIPMessage("partial")[:40]
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, next, partial, at)))
	conflict := append([]byte(nil), partial...)
	conflict[15] ^= 1
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, next, conflict, at)))
	require.EqualValues(t, 1, factory.IntegrityFaults())
	require.EqualValues(t, 1, engine.LimitStats().ConflictingOverlapBytes)
	require.Zero(t, factory.buffered)
	fresh := offlineSIPPacket(t, 5000, retainedSIPMessage("fresh"), at.Add(time.Second))
	fresh.Packet().TransportLayer().(*layers.TCP).SYN = true
	fresh.Packet().TransportLayer().(*layers.TCP).ACK = false
	require.NoError(t, engine.Assemble(fresh))
	require.Equal(t, []string{"first", "fresh"}, calls)
	require.NoError(t, factory.Err())
}

func TestOfflineSIPRetainedDirectionsAndCompaction(t *testing.T) {
	handler := NewTUISIPHandler(NewCallTracker(), nil)
	defer handler.Close()
	factory := newOfflineSIPFactory(handler)
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	defer func() { require.NoError(t, engine.Close()) }()
	at := time.Unix(100, 0)
	first := retainedSIPMessage("released")
	partial := retainedSIPMessage("left")[:45]
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 100, append(append([]byte(nil), first...), partial...), at)))
	require.Equal(t, len(partial), factory.buffered)
	// Opposite half has distinct live bytes at the exact same sequence positions.
	reverse := func(payload []byte) *pipeline.PacketEnvelope {
		env := offlineSIPPacket(t, 100, payload, at)
		ip := env.Packet().NetworkLayer().(*layers.IPv4)
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		return env
	}
	right := retainedSIPMessage("right")[:46]
	require.NoError(t, engine.Assemble(reverse(right)))
	require.NoError(t, engine.Assemble(reverse(right)))
	require.Zero(t, factory.IntegrityFaults(), "opposite direction is an independent comparison domain")
	old := append([]byte(nil), first...)
	old[5] ^= 1
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 100, old, at)))
	require.Zero(t, factory.IntegrityFaults(), "consuming and compacting first message releases its positions")
	conflict := append([]byte(nil), partial...)
	conflict[10] ^= 1
	require.NoError(t, engine.Assemble(offlineSIPPacket(t, 100+uint32(len(first)), conflict, at)))
	require.EqualValues(t, 1, factory.IntegrityFaults())
	require.Zero(t, factory.buffered, "whole generation drops both directions")
}

func TestOfflineSIPRetainedAntipodalSequenceIsOutsideBuffer(t *testing.T) {
	factory := newOfflineSIPFactory(nil)
	stream := &offlineSIPStream{factory: factory}
	stream.data[0] = []byte("SSH")
	factory.buffered = len(stream.data[0])
	stream.ranges[0] = []offlineSIPSequenceRange{{begin: 0, end: 3, sequence: 0}}
	require.Zero(t, stream.CompareRetainedOverlap(reassembly.TCPDirClientToServer, reassembly.Sequence(0x80000000), []byte("bad")))
	stream.clear(0)
	require.Empty(t, stream.ranges[0])
}
