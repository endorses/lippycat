package radius

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCorrelatorDomainsPreserveKnownTimesAndSeparateIdentity(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			c, _ := testCorrelator(t, CorrelatorConfig{})
			request := correlationObservation(t, 1, 1, 1, 1)
			replay := c.ProcessDomain(clockdomain.Replay, request, at)
			require.Equal(t, AssociationRequest, replay.Association.Status)
			require.True(t, at.Equal(replay.Association.RequestFirstSeen))
			liveAt := time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC)
			c.ProcessDomain(clockdomain.Live, request, liveAt)
			require.Equal(t, 2, c.Stats().Candidates)
			c.AdvanceDomain(clockdomain.Live, liveAt.Add(time.Minute))
			response := correlationObservation(t, 2, 1, 3, 2)
			result := c.ProcessDomain(clockdomain.Replay, response, at.Add(time.Second))
			require.Equal(t, AssociationUnique, result.Association.Status)
			require.Len(t, result.Inherited, 1)
			c.ResetDomain(clockdomain.Live)
			require.Equal(t, 1, c.Stats().Candidates)
			c.AdvanceDomain(clockdomain.Replay, at.Add(30*time.Second))
			require.Equal(t, 0, c.Stats().Candidates)
			require.Equal(t, AssociationExpired, c.ProcessDomain(clockdomain.Replay, response, at.Add(30*time.Second)).Association.Status)
			c.ResetDomain(clockdomain.Replay)
			require.Zero(t, c.Stats().RetainedBytes)
		})
	}
}

func TestCorrelatorDomainProgressRejectsBackwardAuthority(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	request := correlationObservation(t, 1, 1, 1, 1)
	c.AdvanceDomain(clockdomain.Replay, at.Add(time.Minute))
	require.Equal(t, AssociationMissing, c.ProcessDomain(clockdomain.Replay, request, at).Association.Status)
	require.Zero(t, c.Stats().Candidates)
	// Rejected backward competitors leave a bounded quiet guard.
	require.Equal(t, AssociationAmbiguous, c.ProcessDomain(clockdomain.Replay, request, at.Add(time.Minute)).Association.Status)
	c.AdvanceDomain(clockdomain.Replay, at.Add(90*time.Second))
	require.Equal(t, AssociationRequest, c.ProcessDomain(clockdomain.Replay, request, at.Add(90*time.Second)).Association.Status)
	response := correlationObservation(t, 2, 1, 1, 2)
	require.Equal(t, AssociationMissing, c.ProcessDomain(clockdomain.Replay, response, at.Add(89*time.Second)).Association.Status)
	require.Equal(t, AssociationAmbiguous, c.ProcessDomain(clockdomain.Replay, response, at.Add(91*time.Second)).Association.Status)
}

func TestCorrelatorDomainCapacityLossGuardsEveryAffectedClock(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{MaxCandidates: 2, MaxSuppressionKeys: 1})
	live := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	replay := time.Time{}.Add(-30 * time.Second) // QuietGuard deadline is exactly Go-zero.
	c.ProcessDomain(clockdomain.Live, correlationObservation(t, 1, 1, 1, 1), live)
	c.ProcessDomain(clockdomain.Replay, correlationObservation(t, 1, 1, 1, 1), replay)
	c.ProcessDomain(clockdomain.Live, correlationObservation(t, 1, 2, 1, 2), live)
	c.ProcessDomain(clockdomain.Replay, correlationObservation(t, 1, 2, 1, 2), replay)
	require.Zero(t, c.Stats().Candidates)
	require.Zero(t, c.Stats().RetainedBytes)
	require.True(t, c.Stats().GlobalSuppressed)
	// Advancing the far-future Live clock cannot lift Replay's guard.
	c.AdvanceDomain(clockdomain.Live, live.Add(time.Hour))
	result := c.ProcessDomain(clockdomain.Replay, correlationObservation(t, 1, 3, 1, 3), replay.Add(time.Second))
	require.Equal(t, AssociationCapacitySuppressed, result.Association.Status)
	require.True(t, c.Stats().GlobalSuppressed)
	c.AdvanceDomain(clockdomain.Replay, time.Time{}.Add(time.Second))
	require.False(t, c.Stats().GlobalSuppressed)
	require.Equal(t, AssociationRequest, c.ProcessDomain(clockdomain.Replay, correlationObservation(t, 1, 3, 1, 3), time.Time{}.Add(time.Second)).Association.Status)
}

func TestCorrelatorDomainConcurrentAdmissionSharesAllowance(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{MaxCandidates: 1})
	var wg sync.WaitGroup
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		wg.Add(1)
		go func(domain clockdomain.Domain) {
			defer wg.Done()
			c.ProcessDomain(domain, correlationObservation(t, 1, 1, 1, 1), time.Time{})
		}(domain)
	}
	wg.Wait()
	require.Equal(t, 1, c.Stats().Candidates)
	require.EqualValues(t, 1, c.Stats().CapacityLosses)
	c.ResetDomain(clockdomain.Live)
	c.ResetDomain(clockdomain.Replay)
	require.Zero(t, c.Stats().RetainedBytes)
}

func radiusDomainResponse(raw []byte) []byte {
	response := append([]byte(nil), raw...)
	copy(response[12:16], raw[16:20])
	copy(response[16:20], raw[12:16])
	copy(response[20:22], raw[22:24])
	copy(response[22:24], raw[20:22])
	response[28] = 2
	return response
}

func TestCaptureProcessorExplicitDomainsKnownZeroAndBoundary(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
		require.NoError(t, err)
		raw := testIPPacket(false, 1812)
		replay := p.ProcessDomain(clockdomain.Replay, captureTestPacket(raw, at), layers.LinkTypeRaw, "eth0", nil)
		require.Equal(t, AssociationRequest, replay.Association.Status)
		require.True(t, at.Equal(replay.Association.RequestFirstSeen))
		require.NoError(t, ValidateNativeProvenance(replay))
		if at.IsZero() {
			require.Error(t, ValidateProvenance(replay))
		}
		live := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		p.ProcessDomain(clockdomain.Live, captureTestPacket(raw, live), layers.LinkTypeRaw, "eth0", nil)
		require.NoError(t, p.AdvanceBoundary(live.Add(time.Second)))
		response := p.ProcessDomain(clockdomain.Replay, captureTestPacket(radiusDomainResponse(raw), at.Add(time.Second)), layers.LinkTypeRaw, "eth0", nil)
		require.Equal(t, AssociationUnique, response.Association.Status)
		p.AdvanceDomain(clockdomain.Live, live.Add(time.Hour))
		_, stats := p.Stats()
		require.Equal(t, 1, stats.Candidates)
		require.NoError(t, p.ResetDomain(clockdomain.Replay))
		_, stats = p.Stats()
		require.Zero(t, stats.RetainedBytes)
		p.Close()
	}
}

func TestNativeProvenanceZeroCannotInventRequestAuthority(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer p.Close()
	observation := p.ProcessDomain(clockdomain.Replay, captureTestPacket(testIPPacket(false, 1812), time.Time{}), layers.LinkTypeRaw, "eth0", nil)
	require.NoError(t, ValidateNativeProvenance(observation))
	invalid := observation.Clone()
	invalid.Association.RequestInstanceID = Identity{}
	require.Error(t, ValidateNativeProvenance(invalid))
	invalid = observation.Clone()
	invalid.Association.Status = AssociationMissing
	require.Error(t, ValidateNativeProvenance(invalid))
}

func TestCorrelatorUnclockedDomainTaintsWithoutClockOrCandidateAuthority(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{MaxSuppressionKeys: 1})
	request := correlationObservation(t, 1, 1, 1, 1)
	unclocked := c.ProcessUnclockedDomain(clockdomain.Replay, request)
	require.Equal(t, AssociationMissing, unclocked.Association.Status)
	require.NotEmpty(t, unclocked.Direct)
	require.Empty(t, unclocked.Inherited)
	require.Zero(t, c.Stats().Candidates)
	require.Equal(t, 1, c.Stats().SuppressionKeys)
	require.False(t, c.clocks[clockdomain.Replay].known)
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, AssociationAmbiguous, c.ProcessDomain(clockdomain.Replay, request, at).Association.Status)
	c.AdvanceDomain(clockdomain.Live, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC))
	require.Equal(t, 1, c.Stats().SuppressionKeys)
	// A second unknown key exhausts the single shared guard allowance, then
	// the resulting domain guard remains anchored to Replay's own year-0 time.
	c.ProcessUnclockedDomain(clockdomain.Replay, correlationObservation(t, 1, 2, 1, 2))
	require.Zero(t, c.Stats().SuppressionKeys)
	require.True(t, c.Stats().GlobalSuppressed)
	require.Equal(t, AssociationCapacitySuppressed, c.ProcessDomain(clockdomain.Replay, request, at.Add(time.Second)).Association.Status)
	c.AdvanceDomain(clockdomain.Replay, at.Add(31*time.Second))
	require.False(t, c.Stats().GlobalSuppressed)
	require.Equal(t, AssociationRequest, c.ProcessDomain(clockdomain.Replay, request, at.Add(31*time.Second)).Association.Status)
	response := correlationObservation(t, 2, 1, 2, 2)
	require.Equal(t, AssociationMissing, c.ProcessUnclockedDomain(clockdomain.Replay, response).Association.Status)
	require.Equal(t, AssociationAmbiguous, c.ProcessDomain(clockdomain.Replay, response, at.Add(32*time.Second)).Association.Status)
	require.Empty(t, c.ProcessDomain(clockdomain.Replay, response, at.Add(32*time.Second)).Inherited)
}

func TestCaptureProcessorUnclockedDomainPreservesValidationWithoutInheritance(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer p.Close()
	raw := testIPPacket(false, 1812)
	request := p.ProcessUnclockedDomain(clockdomain.Replay, captureTestPacket(raw, time.Time{}), layers.LinkTypeRaw, "eth0", nil)
	require.NotNil(t, request)
	require.Equal(t, AssociationMissing, request.Association.Status)
	require.NoError(t, ValidateNativeProvenance(request))
	_, stats := p.Stats()
	require.Zero(t, stats.Candidates)
	response := p.ProcessDomain(clockdomain.Replay, captureTestPacket(radiusDomainResponse(raw), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)), layers.LinkTypeRaw, "eth0", nil)
	require.Equal(t, AssociationAmbiguous, response.Association.Status)
	require.Empty(t, response.Inherited)
	validation, _ := p.Stats()
	require.EqualValues(t, 2, validation.Valid)
}

func TestCorrelatorDomainCounterEpochsDoNotDuplicateGlobalGauges(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	at := time.Unix(100, 0)
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		require.Equal(t, AssociationMissing, c.ProcessDomain(domain, correlationObservation(t, 2, 1, 1, 1), at).Association.Status)
	}
	c.ProcessDomain(clockdomain.Replay, correlationObservation(t, 1, 2, 1, 2), at)
	stats := c.Stats()
	require.EqualValues(t, 2, stats.Missing)
	require.EqualValues(t, 1, stats.Requests)
	require.Equal(t, 1, stats.Candidates)
	require.Positive(t, stats.RetainedBytes)
	c.ResetDomain(clockdomain.Live)
	require.EqualValues(t, 2, c.Stats().Missing, "plain state retirement preserves counters")
	c.ResetDomainStats(clockdomain.Live)
	after := c.Stats()
	require.EqualValues(t, 1, after.Missing)
	require.EqualValues(t, 1, after.Requests)
	require.Equal(t, stats.Candidates, after.Candidates)
	require.Equal(t, stats.RetainedBytes, after.RetainedBytes)
	c.ResetDomainStats(clockdomain.Replay)
	require.Equal(t, CorrelatorStats{}, c.Stats())
}

func TestCaptureProcessorRotationsResetOnlyMatchingCounterEpoch(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer p.Close()
	at := time.Unix(100, 0)
	response := radiusDomainResponse(testIPPacket(false, 1812))
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		observation := p.ProcessDomain(domain, captureTestPacket(response, at), layers.LinkTypeRaw, "eth0", nil)
		require.Equal(t, AssociationMissing, observation.Association.Status)
	}
	validation, stats := p.Stats()
	require.EqualValues(t, 2, validation.Valid)
	require.EqualValues(t, 2, stats.Missing)
	require.NoError(t, p.AdvanceBoundary(at.Add(time.Second)))
	validation, stats = p.Stats()
	require.EqualValues(t, 1, validation.Valid)
	require.EqualValues(t, 1, stats.Missing)
	require.NoError(t, p.ResetDomain(clockdomain.Replay))
	validation, stats = p.Stats()
	require.Equal(t, ValidationStats{}, validation)
	require.Equal(t, CorrelatorStats{}, stats)
}

func TestCaptureBoundaryEntropyFailureRetiresOnlyLiveAndCanRecover(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer p.Close()
	raw := testIPPacket(false, 1812)
	live := time.Unix(100, 0)
	replay := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, item := range []struct {
		domain clockdomain.Domain
		at     time.Time
	}{{clockdomain.Live, live}, {clockdomain.Replay, replay}} {
		require.Equal(t, AssociationRequest, p.ProcessDomain(item.domain, captureTestPacket(raw, item.at), layers.LinkTypeRaw, "eth0", nil).Association.Status)
	}
	entropyFailure := errors.New("test entropy failure")
	// This factory belongs only to this fixture; no global random source changes.
	p.newIngress = func(CaptureScope, ...uint16) (*Ingress, error) { return nil, entropyFailure }
	require.ErrorIs(t, p.AdvanceBoundary(live.Add(time.Second)), entropyFailure)
	require.True(t, p.domainFailed[clockdomain.Live])
	require.False(t, p.domainFailed[clockdomain.Replay])
	require.False(t, p.correlator.closed)
	require.Nil(t, p.ProcessDomain(clockdomain.Live, captureTestPacket(raw, live.Add(2*time.Second)), layers.LinkTypeRaw, "eth0", nil))
	response := p.ProcessDomain(clockdomain.Replay, captureTestPacket(radiusDomainResponse(raw), replay.Add(time.Second)), layers.LinkTypeRaw, "eth0", nil)
	require.Equal(t, AssociationUnique, response.Association.Status)
	_, stats := p.Stats()
	require.Equal(t, 1, stats.Candidates)
	p.newIngress = NewIngress
	require.NoError(t, p.AdvanceBoundary(live.Add(time.Second)))
	require.False(t, p.domainFailed[clockdomain.Live])
	require.Equal(t, AssociationRequest, p.ProcessDomain(clockdomain.Live, captureTestPacket(raw, live.Add(2*time.Second)), layers.LinkTypeRaw, "eth0", nil).Association.Status)
	replayStats := p.correlator.DomainStats(clockdomain.Replay)
	require.EqualValues(t, 1, replayStats.Requests)
	require.EqualValues(t, 1, replayStats.Unique)
	require.Zero(t, replayStats.Candidates)
	require.Zero(t, replayStats.RetainedBytes)
	require.False(t, replayStats.GlobalSuppressed)
	require.Equal(t, CorrelatorStats{}, p.correlator.DomainStats(clockdomain.Domain(9)))
	require.Equal(t, 2, p.correlator.Stats().Candidates, "DomainStats must not clone aggregate gauges")
}
