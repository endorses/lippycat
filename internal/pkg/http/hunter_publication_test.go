//go:build hunter || tap || all

package http

import (
	"context"
	"fmt"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func publicationTestOwner(t *testing.T, p *HTTPPacketProcessor, flow string) *hunterHTTPConnection {
	t.Helper()
	session := p.store.Open(HunterSessionKey{Flow: flow})
	require.NotNil(t, session)
	q, err := p.store.ReserveMetadata(session, int(unsafe.Sizeof(hunterHTTPConnection{})))
	require.NoError(t, err)
	g := &hunterHTTPConnection{processor: p, session: session, quota: q, localGeneration: 1, filter: NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})}
	p.store.mu.Lock()
	session.publicationOwner = g
	p.store.mu.Unlock()
	return g
}

func publicationTestAdd(t *testing.T, p *HTTPPacketProcessor, g *hunterHTTPConnection, text string, begin int64) []byte {
	t.Helper()
	info := retentionPacket(t, text)
	id, err := p.store.Buffer(g.session, info)
	require.NoError(t, err)
	require.NoError(t, p.store.Register(g.session, id, HTTPOriginalRange{Begin: begin, End: begin + int64(len(text))}))
	return info.Packet.Data()
}

func publicationTestResolve(t *testing.T, p *HTTPPacketProcessor, g *hunterHTTPConnection, end int64, accepted bool) {
	t.Helper()
	id := HTTPOwnerID{}
	require.NoError(t, p.store.Cover(g.session, HTTPOriginalRange{End: end}, id))
	require.NoError(t, p.store.Resolve(g.session, id, &types.HTTPMetadata{Host: "allowed.test"}, accepted))
	g.drain()
}

func TestHTTPHunterGlobalFrontierPinsEndedPublisher(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	a, b := publicationTestOwner(t, p, "a"), publicationTestOwner(t, p, "b")
	first := publicationTestAdd(t, p, a, "aaaa", 0)
	middle := publicationTestAdd(t, p, b, "bbbb", 0)
	last := publicationTestAdd(t, p, a, "cccc", 4)
	publicationTestResolve(t, p, b, 4, true)
	b.EndHTTPStream()
	require.Empty(t, provider.wire())
	p.store.mu.Lock()
	require.Same(t, b, b.session.publicationOwner)
	require.Positive(t, b.quota.bytes, "the ended publisher and routing state remain charged behind the frontier")
	p.store.mu.Unlock()
	publicationTestResolve(t, p, a, 8, true)
	require.Equal(t, [][]byte{first, middle, last}, provider.wire())
	p.store.mu.Lock()
	require.Nil(t, b.session.publicationOwner)
	require.Zero(t, b.quota.bytes)
	p.store.mu.Unlock()
	a.EndHTTPStream()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterFinalizedRemoteSelectionSurvivesIndependentProbeBehindFrontier(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	a, b := publicationTestOwner(t, p, "unfinished"), publicationTestOwner(t, p, "completed")
	// No local positive selector: actual publication first probes packet-local
	// evidence, which deliberately does not select these HTTP-only originals.
	b.filter = nil
	publicationTestAdd(t, p, a, "old-prefix", 0)
	first := publicationTestAdd(t, p, b, "new-head", 0)
	last := publicationTestAdd(t, p, b, "new-tail", 8)
	publicationTestResolve(t, p, b, 16, true)
	b.EndHTTPStream()
	require.Empty(t, provider.wire(), "the old unfinished original holds ordered publication")
	p.store.mu.Lock()
	finalized := b.session.finalized
	p.store.mu.Unlock()
	require.True(t, finalized)
	// EOF settles the older unselected flow. Already completed and finalized
	// HTTP originals must still reach their remote owner selection afterwards.
	a.EndHTTPStream()
	require.Equal(t, [][]byte{first, last}, provider.wire())
	require.EqualValues(t, 2, p.GetBufferStats().ForwardedPackets)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

type httpFinitePublicationTestProvider struct {
	*hunterHTTPTestProvider
	enter func(context.Context)
}

func (p *httpFinitePublicationTestProvider) SelectHTTPOriginalOwners(s HTTPSelectionSnapshot, owners []HTTPOwnerSelection, limit int) (HTTPSelectedContribution, error) {
	selected, err := p.hunterHTTPTestProvider.SelectHTTPOriginalOwners(s, owners, limit)
	if forward := selected.ForwardRetained; forward != nil {
		selected.ForwardDetached = func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
			p.enter(ctx)
			return forward(info, metadata, guard, release)
		}
	}
	return selected, err
}

func TestHTTPFinitePublicationRetainsTheOrderedFrontierUntilDetachedDrain(t *testing.T) {
	type holderKey struct{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	entered := make(chan any, 3)
	resume := make(chan struct{})
	provider := &httpFinitePublicationTestProvider{hunterHTTPTestProvider: newHunterHTTPTestProvider(), enter: func(ctx context.Context) {
		entered <- ctx.Value(holderKey{})
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}}
	p, err := NewHTTPPacketProcessor(ctx, provider, nil, hunterHTTPTestConfig())
	require.NoError(t, err)
	t.Cleanup(p.Close)
	p.SetFinitePublication(true)
	a, b := publicationTestOwner(t, p, "first"), publicationTestOwner(t, p, "second")
	first := publicationTestAdd(t, p, a, "aaaa", 0)
	second := publicationTestAdd(t, p, b, "bbbb", 0)
	last := publicationTestAdd(t, p, a, "cccc", 4)
	publicationTestResolve(t, p, b, 4, true)
	b.EndHTTPStream()
	publicationTestResolve(t, p, a, 8, true)
	a.EndHTTPStream()
	require.Empty(t, entered, "native callbacks only request finite publication")
	require.Empty(t, provider.wire())

	done := make(chan struct{})
	go func() {
		p.DrainFinitePublication(context.WithValue(ctx, holderKey{}, "raw owner"))
		close(done)
	}()
	select {
	case owner := <-entered:
		require.Equal(t, "raw owner", owner)
	case <-ctx.Done():
		t.Fatal("the first original did not reach detached publication")
	}
	require.Empty(t, entered, "later originals cannot overtake a waiting head")
	require.Positive(t, p.GetBufferStats().RetainedPackets)
	close(resume)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("detached publication did not join")
	}
	require.Equal(t, [][]byte{first, second, last}, provider.wire())
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterGlobalFrontierAdvancesOnTerminalOriginal(t *testing.T) {
	for _, reason := range []string{"nonmatch", "abort", "EOF", "drop"} {
		t.Run(reason, func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
			a, b := publicationTestOwner(t, p, "a"), publicationTestOwner(t, p, "b")
			publicationTestAdd(t, p, a, "aaaa", 0)
			want := publicationTestAdd(t, p, b, "bbbb", 0)
			publicationTestResolve(t, p, b, 4, true)
			require.Empty(t, provider.wire())
			switch reason {
			case "nonmatch":
				publicationTestResolve(t, p, a, 4, false)
			case "abort":
				a.fail("fixture")
			case "EOF":
				a.EndHTTPStream()
			case "drop":
				require.True(t, p.store.DropOriginal(a.session, 1))
				a.drain()
			}
			require.Equal(t, [][]byte{want}, provider.wire())
			a.EndHTTPStream()
			b.EndHTTPStream()
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterMetadataOmitsInvalidUTF8AfterSelection(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	info := hunterHTTPTestPacket(t, false, 100, true, "GET /keep HTTP/1.1\r\nHost: allowed.test\r\nUser-Agent: \xff\r\n\r\n")
	p.ProcessPacket(info)
	p.FinishCapture()
	require.Equal(t, [][]byte{info.Packet.Data()}, provider.wire())
	provider.mu.Lock()
	require.Len(t, provider.messages, 1)
	require.Empty(t, provider.messages[0].UserAgent)
	require.Equal(t, "allowed.test", provider.messages[0].Host)
	require.Equal(t, "/keep", provider.messages[0].Path)
	provider.mu.Unlock()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

type httpBlockedPublisher struct {
	*hunterHTTPTestProvider
	entered chan struct{}
	resume  chan struct{}
}

func (p *httpBlockedPublisher) SelectHTTPOriginalOwners(s HTTPSelectionSnapshot, owners []HTTPOwnerSelection, limit int) (HTTPSelectedContribution, error) {
	selected, err := p.hunterHTTPTestProvider.SelectHTTPOriginalOwners(s, owners, limit)
	if forward := selected.ForwardRetained; forward != nil {
		selected.ForwardRetained = func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
			close(p.entered)
			<-p.resume
			return forward(info, metadata, guard, release)
		}
	}
	return selected, err
}
func TestHTTPHunterGlobalFrontierPinsActivePublisherThroughEnd(t *testing.T) {
	provider := &httpBlockedPublisher{hunterHTTPTestProvider: newHunterHTTPTestProvider(), entered: make(chan struct{}), resume: make(chan struct{})}
	p, err := NewHTTPPacketProcessor(context.Background(), provider, nil, hunterHTTPTestConfig())
	require.NoError(t, err)
	t.Cleanup(p.Close)
	g := publicationTestOwner(t, p, "active")
	want := publicationTestAdd(t, p, g, "active", 0)
	require.NoError(t, p.store.Cover(g.session, HTTPOriginalRange{End: 6}, HTTPOwnerID{}))
	require.NoError(t, p.store.Resolve(g.session, HTTPOwnerID{}, &types.HTTPMetadata{Host: "allowed.test"}, true))
	done := make(chan struct{})
	go func() { p.drainPublication(); close(done) }()
	select {
	case <-provider.entered:
	case <-time.After(5 * time.Second):
		close(provider.resume)
		t.Fatal("publisher was not entered")
	}
	g.EndHTTPStream()
	p.store.mu.Lock()
	active, charged, owner := g.session.publicationActive, g.quota.bytes, g.session.publicationOwner
	p.store.mu.Unlock()
	// Unblock before assertions so a failure cannot strand the production join.
	close(provider.resume)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("publisher did not retire")
	}
	require.Equal(t, 1, active)
	require.Positive(t, charged, "End must retain the active publisher descriptor and routing custody")
	require.Same(t, g, owner)
	require.Equal(t, [][]byte{want}, provider.wire())
	p.store.mu.Lock()
	active, charged, owner = g.session.publicationActive, g.quota.bytes, g.session.publicationOwner
	p.store.mu.Unlock()
	require.Zero(t, active)
	require.Zero(t, charged)
	require.Nil(t, owner)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterIndependentProducerLeaseSurvivesSemanticFailure(t *testing.T) {
	for _, independent := range []bool{false, true} {
		t.Run(fmt.Sprint(independent), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.hold, provider.independent = true, independent
			p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
			g := publicationTestOwner(t, p, "held")
			if independent {
				g.filter = nil
			}
			want := publicationTestAdd(t, p, g, "original", 0)
			if independent {
				g.drain()
			} else {
				publicationTestResolve(t, p, g, 8, true)
			}
			require.Equal(t, 1, provider.pendingCount())
			g.fail("later reconstruction")
			g.fail("duplicate reconstruction callback")
			expectedLoss := uint64(1)
			if independent {
				expectedLoss = 0
			}
			require.Equal(t, expectedLoss, p.GetBufferStats().LostPackets)
			provider.mu.Lock()
			observerLoss, incidents := provider.losses, provider.incidents
			provider.mu.Unlock()
			require.Equal(t, expectedLoss, observerLoss)
			require.EqualValues(t, 1, incidents, "analysis-only failure remains visible once")
			g.EndHTTPStream()
			provider.seal()
			if independent {
				require.Equal(t, [][]byte{want}, provider.wire())
			} else {
				require.Empty(t, provider.wire())
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterGlobalFrontierParksIndependentAuthorityBeforeFraming(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		t.Run(fmt.Sprint(revoked), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.independent = true
			p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
			a, b := publicationTestOwner(t, p, "http-only"), publicationTestOwner(t, p, "original-local")
			b.filter = nil
			first := publicationTestAdd(t, p, a, "aaaa", 0)
			second := publicationTestAdd(t, p, b, "bbbb", 0)
			require.NoError(t, b.drainOriginal(1))
			require.Empty(t, provider.wire(), "a later independent proof cannot publish ahead of the frontier")
			require.Equal(t, 1, p.GetBufferStats().LeasedPackets)
			require.Equal(t, 2, p.GetBufferStats().RetainedPackets, "parked leases retain the original packet charge")
			b.fail("malformed later HTTP framing")
			require.Zero(t, p.GetBufferStats().LostPackets, "preserved parked originals are not packet loss")
			b.EndHTTPStream()
			p.store.mu.Lock()
			owner, queued, charged := b.session.publicationOwner, b.session.publicationQueued, b.quota.bytes
			p.store.mu.Unlock()
			require.Same(t, b, owner)
			require.Equal(t, 1, queued)
			require.Positive(t, charged, "an ended empty local queue still owns its globally parked lease")
			if revoked {
				provider.lifetime.Store(2)
			}
			publicationTestResolve(t, p, a, 4, true)
			if revoked {
				require.Empty(t, provider.wire(), "parking never renews a captured selection lifetime")
			} else {
				require.Equal(t, [][]byte{first, second}, provider.wire())
			}
			a.EndHTTPStream()
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
			require.Zero(t, p.GetBufferStats().LeasedPackets)
		})
	}
}

func TestHTTPHunterGlobalParkedLeaseRetiresOnPublisherCancellation(t *testing.T) {
	provider := &httpRefusedPublication{hunterHTTPTestProvider: newHunterHTTPTestProvider(), failure: context.Canceled}
	provider.independent = true
	p, err := NewHTTPPacketProcessor(context.Background(), provider, nil, hunterHTTPTestConfig())
	require.NoError(t, err)
	t.Cleanup(p.Close)
	a, b := publicationTestOwner(t, p, "incomplete"), publicationTestOwner(t, p, "parked")
	b.filter = nil
	publicationTestAdd(t, p, a, "aaaa", 0)
	publicationTestAdd(t, p, b, "bbbb", 0)
	require.NoError(t, b.drainOriginal(1))
	b.EndHTTPStream()
	require.Equal(t, 1, p.GetBufferStats().LeasedPackets)
	a.EndHTTPStream()
	require.Zero(t, p.GetBufferStats().LeasedPackets, "a canceled publisher cannot strand the parked proof or raw original")
	require.Zero(t, p.GetBufferStats().ForwardedPackets)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterPreFencedAbortReportsRawLossExactlyOnce(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	g := publicationTestOwner(t, p, "pre-fenced")
	publicationTestAdd(t, p, g, "original", 0)
	p.store.mu.Lock()
	p.store.abort(g.session) // A graph/page preflight can fence before its callback returns.
	p.store.mu.Unlock()
	g.fail("preflight")
	g.fail("repeated callback")
	require.EqualValues(t, 1, p.GetBufferStats().LostPackets)
	provider.mu.Lock()
	lost, incidents := provider.losses, provider.incidents
	provider.mu.Unlock()
	require.EqualValues(t, 1, lost)
	require.EqualValues(t, 1, incidents)
	g.EndHTTPStream()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterIncomingRefusalCountsOnlyUnadmittedOriginal(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	cfg := hunterHTTPTestConfig()
	cfg.Buffer.MaxPackets = 1
	p := hunterHTTPTestProcessor(t, provider, nil, cfg)
	a, b := publicationTestOwner(t, p, "retained"), publicationTestOwner(t, p, "refused")
	publicationTestAdd(t, p, a, "retained", 0)
	info := hunterHTTPTestPacket(t, false, 100, true, "new original")
	incoming, err := b.retain(info.Packet.TransportLayer().(*layers.TCP), reassembly.TCPDirClientToServer, &hunterHTTPContext{info: info})
	require.Error(t, err)
	require.EqualValues(t, 1, incoming)
	b.failWithIncomingLoss("original_limit", incoming)
	require.EqualValues(t, 1, p.GetBufferStats().LostPackets)
	require.Equal(t, 1, p.GetBufferStats().RetainedPackets, "another flow's retained original remains independently charged")
	b.EndHTTPStream()
	a.EndHTTPStream()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterFailedGenerationStillProbesCurrentIndependentOriginal(t *testing.T) {
	for _, tc := range []struct {
		name               string
		positive, withdraw bool
	}{
		{name: "current independent"}, {name: "withdrawn before seal", withdraw: true}, {name: "local positive conjunct", positive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.independent, provider.hold = true, true
			var filter *ContentFilter
			if tc.positive {
				filter = NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})
			}
			p := hunterHTTPTestProcessor(t, provider, filter, hunterHTTPTestConfig())
			first := hunterHTTPTestPacket(t, false, 100, true, "")
			p.ProcessPacket(first)
			native := p.factory.native.(*httpStreamFactory)
			native.admissionMu.Lock()
			var owner *hunterHTTPConnection
			for c := range native.controls {
				owner, _ = c.observer.(*hunterHTTPConnection)
				if owner != nil {
					break
				}
			}
			native.admissionMu.Unlock()
			require.NotNil(t, owner)
			owner.fail("prior interpretation failed")
			later := hunterHTTPTestPacket(t, false, 101, false, "uninterpretable but original-local bytes")
			p.ProcessPacket(later)
			p.FinishCapture()
			if tc.withdraw {
				provider.lifetime.Store(2)
			}
			provider.seal()
			if tc.positive || tc.withdraw {
				require.Empty(t, provider.wire(), "a failed interpretation cannot create a local or current policy match")
			} else {
				require.Equal(t, [][]byte{first.Packet.Data(), later.Packet.Data()}, provider.wire())
				require.Zero(t, p.GetBufferStats().LostPackets)
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}
