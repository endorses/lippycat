//go:build cli || tui || all

package tls

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestRetryIsNotCountedAsFinalServerHello(t *testing.T) {
	aggregate := NewAggregator(10)
	aggregate.RecordHandshake(&types.TLSMetadata{HandshakeType: "ClientHello", ClientHelloObserved: true}, "", "")
	aggregate.RecordHandshake(&types.TLSMetadata{HandshakeType: "HelloRetryRequest", IsServer: true}, "", "")
	require.Zero(t, aggregate.Stats().ServerHelloCount)
	aggregate.RecordHandshake(&types.TLSMetadata{HandshakeType: "ServerHello", IsServer: true}, "", "")
	require.Equal(t, 1, aggregate.Stats().ServerHelloCount)
	require.Equal(t, 1, aggregate.Stats().ClientHelloCount)
	require.Equal(t, 3, aggregate.Stats().TotalHandshakes)
}
