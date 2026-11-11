package capture

import (
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
	"time"
)

func TestTCPAssemblerNamespaceExpiryAndEOFIsolation(t *testing.T) {
	f := &nativeNamespaceFactory{streams: make(map[string]*nativeNamespaceStream)}
	a := NewTCPAssembler(f)
	defer a.FlushAll()
	at := time.Unix(100, 0)
	tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: 100, SYN: true, BaseLayer: layers.BaseLayer{Payload: []byte("data")}}
	tcp.SetInternalPortsForTesting()
	for _, ns := range []string{"live/a", "replay/a", "replay/b"} {
		a.AssembleWithContext(limitTestNetFlow, tcp, nativeNamespaceContext{ns, at})
	}
	_, closed := a.FlushCloseOlderThanMatching(at.Add(time.Second), func(ns string) bool { return strings.HasPrefix(ns, "live/") })
	require.Positive(t, closed)
	require.EqualValues(t, 1, f.streams["live/a"].completed.Load())
	require.Zero(t, f.streams["replay/a"].completed.Load())
	require.Equal(t, 1, a.FlushAllMatching(func(ns string) bool { return ns == "replay/a" }))
	require.EqualValues(t, 1, f.streams["replay/a"].completed.Load())
	require.Zero(t, f.streams["replay/b"].completed.Load())
	require.Equal(t, 1, a.FlushAll())
	require.EqualValues(t, 1, f.streams["replay/b"].completed.Load())
}

type sharedDomainPages struct{ active, peak, refused int }

func (p *sharedDomainPages) ReservePages(n int, _ reassembly.AssemblerContext) bool {
	if p.active+n > 1 {
		p.refused++
		return false
	}
	p.active += n
	if p.active > p.peak {
		p.peak = p.active
	}
	return true
}
func (p *sharedDomainPages) ReleasePages(n int, _ reassembly.AssemblerContext) { p.active -= n }

func TestTCPAssemblerDomainsSharePageAdmission(t *testing.T) {
	f := &nativeNamespaceFactory{streams: make(map[string]*nativeNamespaceStream)}
	a := NewTCPAssembler(f)
	pages := &sharedDomainPages{}
	a.SetPageRetention(pages)
	feed := func(ns string, seq uint32, syn bool, payload string) {
		tcp := &layers.TCP{SrcPort: 53000, DstPort: 80, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}
		tcp.SetInternalPortsForTesting()
		a.AssembleWithContext(limitTestNetFlow, tcp, nativeNamespaceContext{ns, time.Unix(100, 0)})
	}
	feed("live", 100, true, "")
	feed("replay", 100, true, "")
	feed("live", 110, false, "queued live")
	require.Equal(t, 1, pages.active)
	feed("replay", 110, false, "queued replay")
	require.Equal(t, 1, pages.refused)
	require.Equal(t, 1, pages.peak)
	require.Equal(t, 1, pages.active)
	a.FlushAllMatching(func(ns string) bool { return ns == "replay" })
	require.Equal(t, 1, pages.active)
	a.FlushAll()
	require.Zero(t, pages.active)
}
