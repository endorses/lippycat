package capture

import (
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTCPAssemblerInclusiveExpirySerializesScopedExplicitFlush(t *testing.T) {
	factory := &nativeNamespaceFactory{streams: make(map[string]*nativeNamespaceStream)}
	assembler := NewTCPAssembler(factory)
	t.Cleanup(func() { assembler.FlushAll() })
	at := time.Unix(100, 0)
	feed := func(namespace string, seq uint32, syn bool, payload string) {
		tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}
		tcp.SetInternalPortsForTesting()
		assembler.AssembleWithContext(limitTestNetFlow, tcp, nativeNamespaceContext{namespace, at})
	}
	for _, namespace := range []string{"live/target", "replay/independent"} {
		feed(namespace, 100, true, "")
		feed(namespace, 110, false, "pending")
	}
	assembler.FlushCloseOlderThanMatching(at, nil)
	require.Zero(t, factory.streams["live/target"].completed.Load())
	require.Zero(t, assembler.LimitStats().ExplicitFlushDiscontinuities)
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			assembler.FlushCloseAtOrBeforeMatching(at, func(namespace string) bool { return namespace == "live/target" })
		}()
	}
	workers.Wait()
	require.EqualValues(t, 1, factory.streams["live/target"].completed.Load())
	require.Equal(t, "pending", string(factory.streams["live/target"].data))
	require.Zero(t, factory.streams["replay/independent"].completed.Load())
	require.Empty(t, factory.streams["replay/independent"].data)
	stats := assembler.LimitStats()
	require.EqualValues(t, 1, stats.ExplicitFlushDiscontinuities)
	require.EqualValues(t, 9, stats.ExplicitFlushMissingBytes)
	require.Zero(t, stats.NormalDiscontinuities)
	require.Zero(t, stats.BufferedPageLimitReleases)
	assembler.FlushCloseAtOrBeforeMatching(at, nil)
	require.EqualValues(t, 1, factory.streams["replay/independent"].completed.Load())
}
