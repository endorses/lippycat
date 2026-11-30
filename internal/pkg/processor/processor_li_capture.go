//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func liCaptureCallKey(packet *types.PacketDisplay, admission *CallAdmission) string {
	if admission != nil && admission.call != nil && admission.call.callID != "" {
		return admission.call.callID
	}
	if packet == nil {
		return ""
	}
	if packet.CaptureCallKey != "" {
		return packet.CaptureCallKey
	}
	if packet.VoIPData != nil {
		return packet.VoIPData.CallID
	}
	return ""
}

// Delivery retains the existing 128-byte private key bound. Logical CIN and
// encoders continue to use the original Call-ID, including the retained v1 store.
func (p *Processor) liDeliveryCallKey(captureKey string) string {
	local, finite := p.packetSource.(*source.LocalSource)
	if (!finite || !local.IsFiniteReplay()) && !p.preparedCallScopes.Load() {
		return captureKey
	}
	scope, _, ok := splitScopedCallKey(captureKey)
	if !ok {
		return captureKey
	}
	digest := sha256.Sum256([]byte("lippycat/li-capture-delivery/v1\x00" + captureKey))
	prefix := liReplayDeliveryPrefix
	if scope == "live" {
		prefix = liLiveDeliveryPrefix
	}
	return prefix + hex.EncodeToString(digest[:])
}

// Only real protocol completion in the original observation may terminate a
// shared logical decision. Physical EOF and repeated observations do not renew
// or retire that record, and cannot terminate a concurrent live sibling.
func (p *Processor) finalizeLILogicalCall(event CallFinalizationEvent) {
	if p.liStorage == nil || p.liStorage.correlation == nil {
		return
	}
	id := event.CallID
	if scope, _, scoped := splitScopedCallKey(id); scoped && isRemotePreparedOwner(callScopeOwner(scope)) {
		// Protocol completion in an imported file retires only that physical
		// observation. It cannot terminalize a shared live logical decision.
		return
	} else if scope, original, scoped := splitScopedCallKey(id); scoped && scope == "live" && p.preparedCallScopes.Load() {
		id = original
	}
	if local, ok := p.packetSource.(*source.LocalSource); ok && local.IsFiniteReplay() {
		scope, original, scoped := splitScopedCallKey(id)
		if scoped {
			if scope != "live" && (callScopeOwner(scope) != "replay/"+local.FirstCaptureEpoch() || event.Reason == CallFinalizationCaptureEnd) {
				return
			}
			id = original
		}
	}
	p.liStorage.correlation.Finalize(id)
}

// One bounded tracker joins deferred local correlation callbacks before the
// physical pass is finalized. It neither owns logical records nor waits on live
// siblings, whose admission is independent of the finite source.
type liCaptureCallbacks struct {
	mu     sync.Mutex
	scope  string
	active uint64
	sealed bool
	done   chan struct{}
}

func (c *liCaptureCallbacks) admit(scope string) (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scope == "" {
		c.scope, c.done = scope, make(chan struct{})
	}
	if c.scope != scope || c.sealed {
		return nil, errors.New("LI capture callback admission crossed an unsettled pass")
	}
	c.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.active--
			if c.sealed && c.active == 0 {
				close(c.done)
			}
		})
	}, nil
}

func (c *liCaptureCallbacks) join(ctx context.Context, scope string) error {
	c.mu.Lock()
	if c.scope == "" {
		c.mu.Unlock()
		return ctx.Err()
	}
	if c.scope != scope {
		c.mu.Unlock()
		return errors.New("LI capture callback settlement scope mismatch")
	}
	if !c.sealed {
		c.sealed = true
		if c.active == 0 {
			close(c.done)
		}
	}
	done := c.done
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		c.mu.Lock()
		c.scope, c.done, c.sealed = "", nil, false
		c.mu.Unlock()
		return nil
	}
}

func (p *Processor) admitLICaptureCallback(packet *types.PacketDisplay) (func(), error) {
	releaseDeferred := func() {}
	if packet != nil && packet.DeferredConsumerAdmission != nil {
		var err error
		releaseDeferred, err = packet.DeferredConsumerAdmission()
		if err != nil {
			return nil, err
		}
	}
	releaseCapture := func() {}
	if packet != nil && packet.ReplayPass != 0 && p.liStorage != nil && strings.HasPrefix(packet.CaptureScope, "replay/") {
		var err error
		if isRemotePreparedOwner(packet.CaptureScope) {
			p.callCompositionMu.Lock()
			capture := p.preparedExternalCaptureForScopeLocked(packet.CaptureScope)
			if capture == nil || capture.admitLI == nil {
				err = errors.New("remote replay callback owner unavailable")
			} else {
				releaseCapture, err = capture.admitLI()
			}
			p.callCompositionMu.Unlock()
		} else {
			releaseCapture, err = p.liStorage.captureCallbacks.admit(packet.CaptureScope)
		}
		if err != nil {
			releaseDeferred()
			return nil, err
		}
	}
	var once sync.Once
	return func() { once.Do(func() { releaseCapture(); releaseDeferred() }) }, nil
}

func (p *Processor) finishLICapturePass(ctx context.Context, scope string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	p.replayFailureMu.Lock()
	failure := p.replayFailure
	p.replayFailureMu.Unlock()
	if failure != nil {
		return failure
	}
	if p.liStorage == nil {
		return ctx.Err()
	}
	return p.liStorage.captureCallbacks.join(ctx, scope)
}

// A finite composition or prepared receiver reserves compact identities. Both
// escape raw packet Call-IDs before using this private namespace.
func (p *Processor) isLIReplayDeliveryKey(key string) bool {
	local, ok := p.packetSource.(*source.LocalSource)
	return (ok && local.IsFiniteReplay() || p.preparedCallScopes.Load()) && strings.HasPrefix(key, liReplayDeliveryPrefix)
}

func (p *Processor) isLIReplayCaptureKey(key string) bool {
	local, ok := p.packetSource.(*source.LocalSource)
	if (!ok || !local.IsFiniteReplay()) && !p.preparedCallScopes.Load() {
		return false
	}
	scope, _, scoped := splitScopedCallKey(key)
	return scoped && strings.HasPrefix(callScopeOwner(scope), "replay/")
}

// The concurrent live sibling retains its lifecycle gate. Resolve its compact
// delivery key using the existing bounded registry rather than a second index.
func (p *Processor) admitLIDeliveryCall(key string, generation uint64) (*CallAdmission, error) {
	local, finite := p.packetSource.(*source.LocalSource)
	if (!finite || !local.IsFiniteReplay()) && !p.preparedCallScopes.Load() || !strings.HasPrefix(key, liLiveDeliveryPrefix) {
		return p.callLifecycle.AdmitGeneration(key, generation)
	}
	p.callLifecycle.mu.Lock()
	original := ""
	for id, call := range p.callLifecycle.active {
		if call.generation == generation && p.liDeliveryCallKey(id) == key {
			original = id
			break
		}
	}
	p.callLifecycle.mu.Unlock()
	if original == "" {
		return nil, &FinalizedCallError{CallID: key}
	}
	return p.callLifecycle.AdmitGeneration(original, generation)
}

func (p *Processor) initializePreparedLI(capture *preparedCallCapture) {
	tracker := &liCaptureCallbacks{}
	scope := capture.scope
	capture.admitLI = func() (func(), error) { return tracker.admit(scope) }
	capture.joinLI = func(ctx context.Context) error {
		p.replayFailureMu.Lock()
		failure := p.replayFailure
		p.replayFailureMu.Unlock()
		if failure != nil {
			return failure
		}
		return tracker.join(ctx, scope)
	}
}
