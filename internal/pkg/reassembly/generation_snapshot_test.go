package reassembly

import (
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestGenerationSnapshotDoesNotAdmitRefreshOrReplace(t *testing.T) {
	factory := &namespaceFactory{}
	a := NewAssembler(NewStreamPool(factory))
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	context := &namespaceContext{assemblerSimpleContext: assemblerSimpleContext{Timestamp: at.Add(time.Hour)}, namespace: "source-a"}
	syn := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: 100, SYN: true}
	syn.SetInternalPortsForTesting()
	require.False(t, a.MatchesCurrentGeneration(netFlow, syn, context))
	require.Empty(t, factory.streams, "a snapshot cannot admit a missing stream")
	feedNamespace(a, "source-a", false, 100, "S", "", at)
	require.True(t, a.MatchesCurrentGeneration(netFlow, syn, context))
	ack := &layers.TCP{SrcPort: 80, DstPort: 53000, Seq: 200, SYN: true, ACK: true}
	ack.SetInternalPortsForTesting()
	require.True(t, a.MatchesCurrentGeneration(netFlow.Reverse(), ack, context))
	replacement := *syn
	replacement.Seq = 500
	require.False(t, a.MatchesCurrentGeneration(netFlow, &replacement, context))
	context.namespace = "source-b"
	require.False(t, a.MatchesCurrentGeneration(netFlow, syn, context))
	require.False(t, a.MatchesCurrentGeneration(netFlow, nil, context))
	require.False(t, a.MatchesCurrentGeneration(netFlow, syn, nil))
	require.Len(t, factory.streams, 1)
	conn := a.connPool.conns[namespaceKey("source-a")]
	require.Equal(t, at, conn.c2s.lastSeen, "membership cannot refresh idle expiry")
	require.False(t, conn.retired)
	feedNamespace(a, "source-a", false, 500, "S", "", at.Add(time.Second))
	require.Len(t, factory.streams, 2, "actual assembly still owns generation replacement")
	context.namespace = "source-a"
	require.True(t, a.MatchesCurrentGeneration(netFlow, &replacement, context))
	require.False(t, a.MatchesCurrentGeneration(netFlow, syn, context))
}

func TestGenerationSnapshotPreservesMatchingLateHandshake(t *testing.T) {
	factory := &namespaceFactory{}
	a := NewAssembler(NewStreamPool(factory))
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	feedNamespace(a, "source", false, 101, "A", "passive", at)
	context := &namespaceContext{assemblerSimpleContext: assemblerSimpleContext{Timestamp: at.Add(time.Second)}, namespace: "source"}
	syn := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: 100, SYN: true}
	syn.SetInternalPortsForTesting()
	require.True(t, a.MatchesCurrentGeneration(netFlow, syn, context))
	syn.Seq = 900
	require.False(t, a.MatchesCurrentGeneration(netFlow, syn, context))
	require.Len(t, factory.streams, 1)
}
