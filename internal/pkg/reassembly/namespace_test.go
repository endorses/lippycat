package reassembly

import (
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type namespaceContext struct {
	assemblerSimpleContext
	namespace string
}

func (c *namespaceContext) ReassemblyNamespace() string { return c.namespace }

type namespaceFactory struct {
	integrityFactory
	namespaces []string
}

func (f *namespaceFactory) New(net, tcp gopacket.Flow, packet *layers.TCP, ac AssemblerContext) Stream {
	namespace := ""
	if c, ok := ac.(StreamNamespaceProvider); ok {
		namespace = c.ReassemblyNamespace()
	}
	f.namespaces = append(f.namespaces, namespace)
	return f.integrityFactory.New(net, tcp, packet, ac)
}
func feedNamespace(a *Assembler, namespace string, reverse bool, seq uint32, flags, payload string, at time.Time) {
	tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: seq, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}
	net := netFlow
	if reverse {
		net = net.Reverse()
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
	}
	for _, flag := range flags {
		switch flag {
		case 'S':
			tcp.SYN = true
		case 'A':
			tcp.ACK = true
		case 'R':
			tcp.RST = true
		case 'F':
			tcp.FIN = true
		}
	}
	tcp.SetInternalPortsForTesting()
	ac := &namespaceContext{assemblerSimpleContext: assemblerSimpleContext{Timestamp: at}, namespace: namespace}
	a.AssembleWithContext(net, tcp, ac)
}
func namespaceKey(namespace string) key {
	tcp := &layers.TCP{SrcPort: 53000, DstPort: 80}
	tcp.SetInternalPortsForTesting()
	return key{network: netFlow, transport: tcp.TransportFlow(), namespace: namespace}
}
func TestStreamNamespaceExactTupleIsolationAndDirection(t *testing.T) {
	f := &namespaceFactory{integrityFactory: integrityFactory{keep: true}}
	a := NewAssembler(NewStreamPool(f))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	common := strings.Repeat("shared-prefix", 400)
	namespaces := []string{"", common + "\x00policy1", common + "\x00policy2"}
	for i, ns := range namespaces {
		payload := []string{"legacy", "alpha", "bravo"}[i]
		feedNamespace(a, ns, false, 100, "S", payload, at)
		feedNamespace(a, ns, true, 900, "SA", "reply-"+payload, at)
	}
	require.Len(t, f.streams, 3)
	require.Equal(t, namespaces, f.namespaces)
	for i, stream := range f.streams {
		payload := []string{"legacy", "alpha", "bravo"}[i]
		require.Equal(t, payload, string(stream.data[0]))
		require.Equal(t, "reply-"+payload, string(stream.data[1]))
		require.Empty(t, stream.events)
		k := namespaceKey(namespaces[i])
		reverse := k.Reverse()
		require.Equal(t, k, reverse.Reverse())
	}
	// Only the matching namespace compares its retained bytes and fences both halves.
	feedNamespace(a, namespaces[1], false, 101, "A", "Alpha", at)
	require.Len(t, f.streams[1].events, 1)
	before := f.streams[1].accepted
	feedNamespace(a, namespaces[1], true, 906, "A", "later", at)
	require.Equal(t, before, f.streams[1].accepted)
	feedNamespace(a, namespaces[2], false, 106, "A", "tail", at)
	require.Equal(t, "bravotail", string(f.streams[2].data[0]))
	require.Empty(t, f.streams[2].events)
	// The native utility's default context continues to address the empty namespace.
	tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: 107, BaseLayer: layers.BaseLayer{Payload: []byte("tail")}}
	tcp.SetInternalPortsForTesting()
	ac := assemblerSimpleContext{Timestamp: at}
	a.AssembleWithContext(netFlow, tcp, &ac)
	require.Len(t, f.streams, 3)
	require.Equal(t, "legacytail", string(f.streams[0].data[0]))
}

func TestStreamNamespaceReplacementExpiryAndFreeSlabRelease(t *testing.T) {
	f := &namespaceFactory{integrityFactory: integrityFactory{keep: true}}
	a := NewAssembler(NewStreamPool(f))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	feedNamespace(a, "old-scope", false, 100, "S", "old", at)
	feedNamespace(a, "live-scope", false, 100, "S", "live", at.Add(10*time.Second))
	live := a.connPool.conns[namespaceKey("live-scope")]
	// A new opening SYN replaces only its own namespace's generation.
	feedNamespace(a, "old-scope", false, 1000, "S", "fresh", at)
	require.Equal(t, 1, f.streams[0].completed)
	require.Zero(t, f.streams[1].completed)
	require.Same(t, live, a.connPool.conns[namespaceKey("live-scope")])
	expired := a.connPool.conns[namespaceKey("old-scope")]
	a.FlushCloseOlderThan(at.Add(time.Second))
	require.Equal(t, 1, f.streams[2].completed)
	require.NotContains(t, a.connPool.conns, namespaceKey("old-scope"))
	require.Zero(t, expired.key, "free slabs must not retain namespace strings")
	require.Same(t, live, a.connPool.conns[namespaceKey("live-scope")])
	feedNamespace(a, "replacement-scope", false, 100, "S", "new-owner", at.Add(10*time.Second))
	replacement := a.connPool.conns[namespaceKey("replacement-scope")]
	require.Same(t, expired, replacement, "reused slab acquires the new exact namespace")
	feedNamespace(a, "replacement-scope", true, 700, "SA", "reverse", at.Add(10*time.Second))
	require.Equal(t, "reverse", string(f.streams[3].data[1]))
	require.Empty(t, f.streams[3].events)
	a.FlushAll()
	require.Empty(t, a.connPool.conns)
	require.Zero(t, a.pc.used)
	for _, free := range a.connPool.free {
		require.Zero(t, free.key.namespace)
	}
}

func TestCloseStreamTargetsExactNamespaceWithoutFlushing(t *testing.T) {
	f := &namespaceFactory{integrityFactory: integrityFactory{keep: true}}
	a := NewAssembler(NewStreamPool(f))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	for _, ns := range []string{"target", "other"} {
		feedNamespace(a, ns, false, 100, "S", "prefix", at)
		feedNamespace(a, ns, false, 120, "A", "queued", at)
		feedNamespace(a, ns, true, 700, "SA", "reverse", at)
	}
	k := namespaceKey("target")
	require.False(t, a.CloseStream(k.network, k.transport, "missing"))
	require.Len(t, f.streams, 2)
	require.Zero(t, f.streams[0].completed)
	require.Zero(t, f.streams[1].completed)
	used := a.pc.used
	require.Positive(t, used)
	require.True(t, a.CloseStream(k.network.Reverse(), k.transport.Reverse(), k.namespace))
	require.Equal(t, 1, f.streams[0].completed)
	require.Zero(t, f.streams[1].completed)
	require.Equal(t, "prefix", string(f.streams[0].data[0]), "queued suffix must not be flushed during targeted retirement")
	require.Empty(t, f.streams[0].gaps)
	require.Less(t, a.pc.used, used)
	require.NotContains(t, a.connPool.conns, k)
	require.Contains(t, a.connPool.conns, namespaceKey("other"))
	require.False(t, a.CloseStream(k.network, k.transport, k.namespace))
	require.Equal(t, 1, f.streams[0].completed)
	require.Zero(t, a.connPool.OrphanControls(), "targeted lookup must not synthesize admission controls")
	a.FlushAll()
	require.Zero(t, a.pc.used)
}

type namespaceRetainingFactory struct{ stream integrityStream }
type namespaceRetainingStream struct{ *integrityStream }

func (f *namespaceRetainingFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, AssemblerContext) Stream {
	return namespaceRetainingStream{&f.stream}
}
func (s namespaceRetainingStream) ReassemblyComplete(AssemblerContext) bool {
	s.completed++
	return false
}
func TestCloseStreamRemovesUtilityRetentionRequest(t *testing.T) {
	f := &namespaceRetainingFactory{}
	a := NewAssembler(NewStreamPool(f))
	feedNamespace(a, "namespace", false, 100, "S", "payload", time.Unix(100, 0))
	k := namespaceKey("namespace")
	require.True(t, a.CloseStream(k.network, k.transport, k.namespace))
	require.Empty(t, a.connPool.conns)
	require.Equal(t, 1, f.stream.completed)
	require.False(t, a.CloseStream(k.network, k.transport, k.namespace))
	a.FlushAll()
	require.Equal(t, 1, f.stream.completed)
}
