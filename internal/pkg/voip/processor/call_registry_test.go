package processor

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/stretchr/testify/require"
)

type lifecycleEvent struct {
	callID string
	reason callregistry.EndReason
}

type recordingLifecycleObserver struct {
	mu     sync.Mutex
	events []lifecycleEvent
}

func (o *recordingLifecycleObserver) OnCallStarted(call callregistry.Call) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, lifecycleEvent{callID: call.CallID})
}

func (o *recordingLifecycleObserver) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, lifecycleEvent{callID: call.CallID, reason: reason})
}

func (o *recordingLifecycleObserver) snapshot() []lifecycleEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]lifecycleEvent(nil), o.events...)
}

func TestCallRegistryCapacityAndLifecycleOrdering(t *testing.T) {
	observer := &recordingLifecycleObserver{}
	p := New(Config{MaxCalls: 2, CallTimeout: time.Hour, LifecycleObservers: []callregistry.LifecycleObserver{observer}})
	p.AssociateEndpoint("one", "192.0.2.1:10000")
	time.Sleep(time.Millisecond)
	p.AssociateEndpoint("two", "192.0.2.2:10002")
	time.Sleep(time.Millisecond)
	p.AssociateEndpoint("three", "192.0.2.3:10004")

	require.Len(t, p.ActiveCalls(), 2)
	_, exists := p.Call("one")
	require.False(t, exists)
	require.Equal(t, []lifecycleEvent{
		{callID: "one"},
		{callID: "two"},
		{callID: "one", reason: callregistry.EndEvicted},
		{callID: "three"},
	}, observer.snapshot())
	p.Close()
}

func TestCallRegistryObserverCanBeAddedAfterConstruction(t *testing.T) {
	p := New(Config{MaxCalls: 10, CallTimeout: time.Hour})
	t.Cleanup(p.Close)
	observer := &recordingLifecycleObserver{}
	p.AddLifecycleObserver(observer)

	p.AssociateEndpoint("call", "192.0.2.1:10000")
	p.CompleteCall("call")

	require.Equal(t, []lifecycleEvent{
		{callID: "call"},
		{callID: "call", reason: callregistry.EndCompleted},
	}, observer.snapshot())
}

func TestDeferredCompletionRetainsAttributionUntilFinalCleanup(t *testing.T) {
	p := New(Config{MaxCalls: 10, CallTimeout: time.Hour})
	t.Cleanup(p.Close)

	var completed []string
	p.SetCompletionHandler(func(call callregistry.Call, reason callregistry.EndReason) {
		require.Equal(t, callregistry.EndCompleted, reason)
		completed = append(completed, call.CallID)
	})
	p.AssociateEndpoint("deferred-call", "192.0.2.20:12000")

	p.CompleteCall("deferred-call")
	p.CompleteCall("deferred-call")
	require.Equal(t, []string{"deferred-call"}, completed)
	require.Equal(t, []string{"deferred-call"}, p.CallIDsForEndpoint("192.0.2.20:12000"))
	require.Equal(t, "deferred-call", p.ResolveMediaEndpoints("192.0.2.20:12000", "").CallID, "trailing media remains eligible during protocol completion")
	_, exists := p.Call("deferred-call")
	require.True(t, exists)

	p.FinalizeCallCleanup("deferred-call")
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.20:12000"))
	_, exists = p.Call("deferred-call")
	require.False(t, exists)
}

func TestDeferredTimeoutRetainsAttributionUntilFinalCleanup(t *testing.T) {
	p := New(Config{MaxCalls: 10, CallTimeout: time.Millisecond})
	t.Cleanup(p.Close)

	var completed []lifecycleEvent
	p.SetCompletionHandler(func(call callregistry.Call, reason callregistry.EndReason) {
		completed = append(completed, lifecycleEvent{callID: call.CallID, reason: reason})
	})
	p.AssociateEndpoint("timed-out", "192.0.2.21:12002")
	p.mu.Lock()
	p.calls["timed-out"].lastUpdated = time.Now().Add(-time.Second)
	p.mu.Unlock()

	p.cleanupExpiredCalls()
	p.cleanupExpiredCalls()
	require.Equal(t, []lifecycleEvent{{callID: "timed-out", reason: callregistry.EndTimeout}}, completed)
	require.Equal(t, []string{"timed-out"}, p.CallIDsForEndpoint("192.0.2.21:12002"),
		"timeout must retain attribution until the shared finalization boundary")

	require.Equal(t, callregistry.MediaUnresolved, p.ResolveMediaEndpoints("192.0.2.21:12002", "").Status)
	p.FinalizeCallCleanup("timed-out")
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.21:12002"))
	_, exists := p.Call("timed-out")
	require.False(t, exists)
}

func TestDeferredCapacityEvictionRetainsAttributionAndSkipsPendingCalls(t *testing.T) {
	p := New(Config{MaxCalls: 1, CallTimeout: time.Hour})
	t.Cleanup(p.Close)

	var completed []lifecycleEvent
	p.SetCompletionHandler(func(call callregistry.Call, reason callregistry.EndReason) {
		completed = append(completed, lifecycleEvent{callID: call.CallID, reason: reason})
	})
	p.AssociateEndpoint("oldest", "192.0.2.22:12004")
	time.Sleep(time.Millisecond)
	p.AssociateEndpoint("middle", "192.0.2.23:12006")
	require.Equal(t, []lifecycleEvent{{callID: "oldest", reason: callregistry.EndEvicted}}, completed)
	require.Equal(t, []string{"oldest"}, p.CallIDsForEndpoint("192.0.2.22:12004"),
		"capacity eviction must retain attribution until the shared finalization boundary")

	time.Sleep(time.Millisecond)
	p.AssociateEndpoint("newest", "192.0.2.24:12008")
	require.Equal(t, []lifecycleEvent{
		{callID: "oldest", reason: callregistry.EndEvicted},
		{callID: "middle", reason: callregistry.EndEvicted},
	}, completed, "capacity checks must not repeatedly schedule an already pending call")

	require.Equal(t, callregistry.MediaUnresolved, p.ResolveMediaEndpoints("192.0.2.22:12004", "").Status)
	p.FinalizeCallCleanup("oldest")
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.22:12004"))
	_, exists := p.Call("oldest")
	require.False(t, exists)
}

func TestCallRegistryB2BUAAssociationsAreCopied(t *testing.T) {
	p := New(Config{MaxCalls: 10, CallTimeout: time.Hour})
	t.Cleanup(p.Close)
	p.AssociateEndpoint("leg-a", "192.0.2.1:10000")
	p.AssociateEndpoint("leg-b", "192.0.2.1:10000")

	got := p.CallIDsForEndpoint("192.0.2.1:10000")
	require.Equal(t, []string{"leg-a", "leg-b"}, got)
	got[0] = "corrupted"
	require.Equal(t, []string{"leg-a", "leg-b"}, p.CallIDsForEndpoint("192.0.2.1:10000"))

	p.CompleteCall("leg-a")
	require.Equal(t, []string{"leg-b"}, p.CallIDsForEndpoint("192.0.2.1:10000"))
}

func TestCallRegistryCompletionAndTimeoutNotifications(t *testing.T) {
	observer := &recordingLifecycleObserver{}
	p := New(Config{MaxCalls: 10, CallTimeout: time.Millisecond, LifecycleObservers: []callregistry.LifecycleObserver{observer}})
	t.Cleanup(p.Close)
	p.AssociateEndpoint("completed", "192.0.2.1:10000")
	p.CompleteCall("completed")
	p.AssociateEndpoint("expired", "192.0.2.2:10002")
	p.mu.Lock()
	p.calls["expired"].lastUpdated = time.Now().Add(-time.Second)
	p.mu.Unlock()
	p.cleanupExpiredCalls()

	require.Equal(t, []lifecycleEvent{
		{callID: "completed"},
		{callID: "completed", reason: callregistry.EndCompleted},
		{callID: "expired"},
		{callID: "expired", reason: callregistry.EndTimeout},
	}, observer.snapshot())
}

func TestCallRegistryConcurrentCloseIsIdempotent(t *testing.T) {
	observer := &recordingLifecycleObserver{}
	p := New(Config{MaxCalls: 10, CallTimeout: time.Hour, LifecycleObservers: []callregistry.LifecycleObserver{observer}})
	p.AssociateEndpoint("b", "192.0.2.2:10002")
	p.AssociateEndpoint("a", "192.0.2.1:10000")

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Close()
		}()
	}
	wg.Wait()

	require.Equal(t, []lifecycleEvent{
		{callID: "b"},
		{callID: "a"},
		{callID: "a", reason: callregistry.EndShutdown},
		{callID: "b", reason: callregistry.EndShutdown},
	}, observer.snapshot())
	require.Empty(t, p.ActiveCalls())
}

func TestCallRegistryConcurrentLifecycleIsCausallyOrdered(t *testing.T) {
	observer := &recordingLifecycleObserver{}
	p := New(Config{MaxCalls: 256, CallTimeout: time.Hour, LifecycleObservers: []callregistry.LifecycleObserver{observer}})

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			callID := fmt.Sprintf("call-%d", i)
			p.AssociateEndpoint(callID, fmt.Sprintf("192.0.2.1:%d", 10000+i))
			p.CompleteCall(callID)
		}()
	}
	wg.Wait()
	p.Close()

	seenStart := make(map[string]bool)
	for _, event := range observer.snapshot() {
		if event.reason == "" {
			seenStart[event.callID] = true
			continue
		}
		require.True(t, seenStart[event.callID], "end notification preceded start for %s", event.callID)
	}
}

func TestCallRegistryNormalizesNegativeCapacity(t *testing.T) {
	p := New(Config{MaxCalls: -1, CallTimeout: time.Hour})
	t.Cleanup(p.Close)

	p.AssociateEndpoint("call", "192.0.2.1:10000")
	_, exists := p.Call("call")
	require.True(t, exists)
	require.Equal(t, 10000, p.config.MaxCalls)
}

func TestCallRegistryBoundsEndpointAssociations(t *testing.T) {
	p := New(Config{
		MaxCalls:                10,
		MaxEndpointsPerCall:     2,
		MaxEndpointAssociations: 3,
		CallTimeout:             time.Hour,
	})
	t.Cleanup(p.Close)

	p.AssociateEndpoint("one", "192.0.2.1:10000")
	p.AssociateEndpoint("one", "192.0.2.1:10002")
	p.AssociateEndpoint("one", "192.0.2.1:10004")
	p.AssociateEndpoint("two", "192.0.2.2:20000")
	p.AssociateEndpoint("two", "192.0.2.2:20002")

	require.Equal(t, []string{"one"}, p.CallIDsForEndpoint("192.0.2.1:10000"))
	require.Equal(t, []string{"one"}, p.CallIDsForEndpoint("192.0.2.1:10002"))
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:10004"))
	require.Equal(t, []string{"two"}, p.CallIDsForEndpoint("192.0.2.2:20000"))
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.2:20002"))
	require.Len(t, p.registry.EndpointsForCall("one"), 2)
	require.Len(t, p.registry.EndpointsForCall("two"), 1)

	p.CompleteCall("one")
	require.Len(t, p.registry.EndpointsForCall("two"), 1)
}
