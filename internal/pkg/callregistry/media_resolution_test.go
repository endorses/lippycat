package callregistry

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResolveMediaEndpoints(t *testing.T) {
	registry := New(Config{MaxCalls: 8, MaxEndpointsPerCall: 4})
	now := time.Now()
	for _, id := range []string{"call-a", "call-b", "call-c"} {
		require.True(t, registry.Upsert(Call{CallID: id, LastUpdated: now}))
	}
	registry.AssociateEndpoint("call-a", "192.0.2.1:10000")
	registry.AssociateEndpoint("call-a", "192.0.2.2:20000")
	registry.AssociateEndpoint("call-b", "192.0.2.1:10000")
	registry.AssociateEndpoint("call-b", "192.0.2.3:30000")
	registry.AssociateEndpoint("call-c", "192.0.2.4:40000")

	tests := []struct {
		name        string
		source      string
		destination string
		want        MediaResolution
	}{
		{"unique two-sided intersection", "192.0.2.1:10000", "192.0.2.2:20000", MediaResolution{Status: MediaResolved, CallID: "call-a"}},
		{"unique one-sided owner", "192.0.2.4:40000", "192.0.2.99:9", MediaResolution{Status: MediaResolved, CallID: "call-c"}},
		{"empty result", "192.0.2.98:8", "192.0.2.99:9", MediaResolution{Status: MediaUnresolved}},
		{"shared endpoint ambiguity", "192.0.2.1:10000", "192.0.2.99:9", MediaResolution{Status: MediaAmbiguous}},
		{"contradictory endpoints", "192.0.2.2:20000", "192.0.2.3:30000", MediaResolution{Status: MediaUnresolved}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.want.Status == MediaResolved {
				call, ok := registry.Call(test.want.CallID)
				require.True(t, ok)
				test.want.Lifetime = call.Lifetime
			}
			require.Equal(t, test.want, registry.ResolveMediaEndpoints(test.source, test.destination))
		})
	}
}

func TestResolveMediaEndpointsRemovalAndReuse(t *testing.T) {
	registry := New(Config{MaxCalls: 4, MaxEndpointsPerCall: 2})
	registry.Upsert(Call{CallID: "old"})
	registry.AssociateEndpoint("old", "192.0.2.1:10000")
	oldCall, _ := registry.Call("old")
	require.Equal(t, MediaResolution{Status: MediaResolved, CallID: "old", Lifetime: oldCall.Lifetime}, registry.ResolveMediaEndpoints("192.0.2.1:10000", ""))

	require.True(t, registry.Remove("old", EndCompleted))
	require.Equal(t, MediaResolution{Status: MediaUnresolved}, registry.ResolveMediaEndpoints("192.0.2.1:10000", ""))

	registry.Upsert(Call{CallID: "new"})
	registry.AssociateEndpoint("new", "192.0.2.1:10000")
	newCall, _ := registry.Call("new")
	require.Equal(t, MediaResolution{Status: MediaResolved, CallID: "new", Lifetime: newCall.Lifetime}, registry.ResolveMediaEndpoints("192.0.2.1:10000", ""))
}

func TestCallIDsForEndpointReturnsSnapshot(t *testing.T) {
	registry := New(Config{MaxCalls: 2, MaxEndpointsPerCall: 1})
	registry.Upsert(Call{CallID: "call-a"})
	registry.AssociateEndpoint("call-a", "192.0.2.1:10000")

	owners := registry.CallIDsForEndpoint("192.0.2.1:10000")
	owners[0] = "mutated"
	require.Equal(t, []string{"call-a"}, registry.CallIDsForEndpoint("192.0.2.1:10000"))
}

func TestMediaResolutionKeepsOriginalLifetimeAcrossReuse(t *testing.T) {
	registry := New(Config{MaxCalls: 1, MaxEndpointsPerCall: 1})
	registry.Upsert(Call{CallID: "same"})
	registry.AssociateEndpoint("same", "192.0.2.1:9000")
	old := registry.ResolveMediaEndpoints("192.0.2.1:9000", "")
	registry.Remove("same", EndCompleted)
	registry.Upsert(Call{CallID: "same"})
	registry.AssociateEndpoint("same", "192.0.2.1:9000")
	current := registry.ResolveMediaEndpoints("192.0.2.1:9000", "")
	require.Equal(t, old.CallID, current.CallID)
	require.NotEqual(t, old.Lifetime, current.Lifetime)
	require.Equal(t, old.Lifetime.Session, current.Lifetime.Session)
}

func TestCaptureMediaResolutionFiltersPendingOwnersBeforeIntersection(t *testing.T) {
	c := New(Config{MaxCalls: 3, MaxEndpointsPerCall: 2})
	for _, id := range []string{"expired", "selected", "competitor"} {
		require.True(t, c.Upsert(Call{CallID: id}))
	}
	require.True(t, c.TryAssociateEndpoint("expired", "a"))
	require.True(t, c.TryAssociateEndpoint("expired", "b"))
	require.True(t, c.TryAssociateEndpoint("selected", "a"))
	for _, reason := range []EndReason{EndTimeout, EndEvicted} {
		pending := map[string]EndReason{"expired": reason}
		require.Equal(t, "selected", c.ResolveMediaEndpointsForCapture("a", "b", pending).CallID)
		require.Equal(t, "selected", c.ResolveMediaEndpointsForCapture("b", "a", pending).CallID)
	}
	pending := map[string]EndReason{"expired": EndTimeout}
	require.True(t, c.TryAssociateEndpoint("competitor", "b"))
	require.Equal(t, MediaUnresolved, c.ResolveMediaEndpointsForCapture("a", "b", pending).Status, "disjoint active owners conflict")
	require.True(t, c.TryAssociateEndpoint("competitor", "a"))
	require.Equal(t, MediaAmbiguous, c.ResolveMediaEndpointsForCapture("a", "unused", pending).Status, "a competing live owner still counts")
	require.Equal(t, "competitor", c.ResolveMediaEndpointsForCapture("a", "b", pending).CallID)
	require.Equal(t, []string{"a", "b"}, c.EndpointsForCall("expired"), "old output still owns its associations")
}
