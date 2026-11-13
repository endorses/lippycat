package callregistry

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestPrivateCallKeysKeepRawSnapshotsAndSharedBounds(t *testing.T) {
	c := New(Config{MaxCalls: 2, MaxEndpointsPerCall: 1, MaxEndpointAssociations: 2})
	defer c.Close()
	require.True(t, c.UpsertKey("private-a", Call{CallID: "same", CorrelationKey: "scope-a"}))
	require.True(t, c.UpsertKey("private-b", Call{CallID: "same", CorrelationKey: "scope-b"}))
	a, ok := c.Call("private-a")
	require.True(t, ok)
	b, ok := c.Call("private-b")
	require.True(t, ok)
	require.NotEqual(t, a.Lifetime, b.Lifetime)
	require.Equal(t, "same", a.CallID)
	require.Equal(t, "scope-a", a.CorrelationKey)
	require.False(t, c.UpsertKey("private-a", Call{CallID: "same", CorrelationKey: "scope-b"}), "immutable owner cannot be relabeled")
	require.True(t, c.TryAssociateEndpoint("private-a", "scope-a/endpoint"))
	require.True(t, c.TryAssociateEndpoint("private-b", "scope-b/endpoint"))
	resolution := c.ResolveMediaEndpoints("scope-a/endpoint", "")
	require.Equal(t, "same", resolution.CallID)
	require.Equal(t, "private-a", resolution.PrivateCallKey)
	require.Equal(t, "scope-a", resolution.CorrelationKey)
	require.Equal(t, []string{"same"}, c.CallIDsForEndpoint("scope-a/endpoint"))
	mostRecent, ok := c.MostRecentCallIDForEndpoint("scope-a/endpoint")
	require.True(t, ok)
	require.Equal(t, "same", mostRecent)
	c.Remove("private-a", EndCompleted)
	_, ok = c.Call("private-b")
	require.True(t, ok)
	require.Equal(t, MediaResolved, c.ResolveMediaEndpoints("scope-b/endpoint", "").Status)
	require.True(t, c.UpsertKey("private-c", Call{CallID: "same", CorrelationKey: "scope-c"}))
	require.True(t, c.UpsertKey("private-d", Call{CallID: "same", CorrelationKey: "scope-d"}))
	require.Equal(t, 2, c.ActiveCallCount())
	require.LessOrEqual(t, c.EndpointAssociationCount(), 2)
}

func TestEndpointIndexesBorrowRegistryOwnedPrivateCallKey(t *testing.T) {
	c := New(Config{MaxCalls: 1, MaxEndpointsPerCall: 2, MaxEndpointAssociations: 2})
	defer c.Close()
	owned := strings.Clone("private-physical-file-call-key")
	require.True(t, c.UpsertKey(owned, Call{CallID: "raw", CorrelationKey: "file"}))
	for _, endpoint := range []string{"a", "b"} {
		callerKey := strings.Clone(owned)
		require.False(t, unsafe.StringData(owned) == unsafe.StringData(callerKey))
		require.True(t, c.TryAssociateEndpoint(callerKey, endpoint))
		require.True(t, unsafe.StringData(owned) == unsafe.StringData(c.endpointCalls[endpoint][0]))
		require.True(t, unsafe.StringData(owned) == unsafe.StringData(c.endpointWinner[endpoint]))
	}
}
