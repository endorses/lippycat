//go:build processor || tap || all

package processor

import (
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// liveFragmentRelayAdmission tracks only active best-effort live fragment
// streams. Direct and relayed streams share one slot per original hunter.
type liveFragmentRelayAdmission struct {
	mu     sync.Mutex
	active map[string]struct{}
}

// attachLiveFragmentRelay reserves the stream after immediate-hop and origin
// authorization. The handler must defer the release through its final handoff.
func (p *Processor) attachLiveFragmentRelay(origin string) (func(), error) {
	if origin == "" || len(origin) > observationscope.MaxIdentifierBytes || !utf8.ValidString(origin) || strings.ContainsRune(origin, 0) {
		return nil, status.Error(codes.InvalidArgument, "invalid live physical fragment origin")
	}
	owners := &p.liveFragmentRelayStreams
	owners.mu.Lock()
	defer owners.mu.Unlock()
	if _, active := owners.active[origin]; active {
		return nil, status.Error(codes.Aborted, "best-effort live fragment origin already has an active stream")
	}
	limit := p.config.MaxHunters
	if limit <= 0 {
		limit = constants.DefaultMaxHunters
	}
	if len(owners.active) >= limit {
		return nil, status.Error(codes.ResourceExhausted, "best-effort live fragment stream capacity unavailable")
	}
	if owners.active == nil {
		owners.active = make(map[string]struct{})
	}
	owners.active[origin] = struct{}{}
	return sync.OnceFunc(func() {
		owners.mu.Lock()
		defer owners.mu.Unlock()
		delete(owners.active, origin)
	}), nil
}
