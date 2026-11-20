package capture

import (
	"context"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// OfflineFragmentDiagnostics is the cumulative fragment work of one physical
// offline read pass. IPv4 counters sum the independently bounded file readers;
// IPv6 counters come from their single shared pass pool. Terminal gauges are
// zero after reader retirement. Retirement does not count as idle expiry.
// No source identity or packet contents are retained in this value.
type OfflineFragmentDiagnostics struct {
	IPv4 IPv4DefragSnapshot `json:"ipv4"`
	IPv6 IPv6DefragSnapshot `json:"ipv6"`
}

// OfflineFragmentObserver receives at most one terminal summary per read pass
// including a scan with no fragments. It runs after reader cleanup, outside owner locks,
// including on failure/cancellation. It must not wait for capture shutdown.
type OfflineFragmentObserver func(OfflineFragmentDiagnostics)

type offlineFragmentObserverKey struct{}
type offlineFragmentPassKey struct{}

// WithOfflineFragmentObserver observes actual offline reading, including sorting
// and locator preparation. Header validation and prepared locator replay do not
// generate fragment observations. Reusing ctx for another pass starts fresh.
func WithOfflineFragmentObserver(ctx context.Context, observe OfflineFragmentObserver) context.Context {
	return context.WithValue(ctx, offlineFragmentObserverKey{}, observe)
}

type offlineFragmentPass struct {
	mu             sync.Mutex
	ipv4           IPv4DefragSnapshot
	ipv6           *IPv6Defragmenter
	observe        OfflineFragmentObserver
	optionObserver OfflineFragmentObserver
	started        bool
}

func beginOfflineFragmentPass(ctx context.Context, option ...OfflineFragmentObserver) (context.Context, func()) {
	p := &offlineFragmentPass{}
	if len(option) > 0 {
		p.optionObserver = option[0]
	}
	p.observe, _ = ctx.Value(offlineFragmentObserverKey{}).(OfflineFragmentObserver)
	p.ipv6, _ = ctx.Value(offlineIPv6PoolKey{}).(*IPv6Defragmenter)
	return context.WithValue(ctx, offlineFragmentPassKey{}, p), p.finish
}

func (p *offlineFragmentPass) retireIPv4(d *IPv4Defragmenter) {
	if p == nil || d == nil {
		return
	}
	s := d.Snapshot()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ipv4.ObservedFragments += s.ObservedFragments
	p.ipv4.CompletedDatagrams += s.CompletedDatagrams
	addFragmentRejections(&p.ipv4.RejectedFragments, &p.ipv4.Rejections, s.RejectedFragments, s.Rejections)
	p.ipv4.ExpiredDatagrams += s.ExpiredDatagrams
	p.ipv4.CapacityEvictions += s.CapacityEvictions
}

func (p *offlineFragmentPass) activate() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.started = true
	p.mu.Unlock()
}

func (p *offlineFragmentPass) finish() {
	p.mu.Lock()
	report := OfflineFragmentDiagnostics{IPv4: p.ipv4}
	started := p.started
	p.mu.Unlock()
	if !started {
		return
	}
	if p.ipv6 != nil {
		report.IPv6 = p.ipv6.AggregateSnapshot()
	}
	if report.IPv4.ObservedFragments != 0 || report.IPv6.ObservedFragments != 0 {
		logger.Info("Offline fragment diagnostics", "ipv4", report.IPv4, "ipv6", report.IPv6)
	}
	if p.observe != nil {
		p.observe(report)
	}
	if p.optionObserver != nil {
		p.optionObserver(report)
	}
}
