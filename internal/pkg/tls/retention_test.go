//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"bytes"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestHandshakeRetentionShapeCoversNativeFieldsWithoutMutation(t *testing.T) {
	record := clientHelloFixture(t)
	message := record[5:]
	original := bytes.Clone(message)
	shape, ok := retentionHandshakeShape(message)
	require.True(t, ok)
	metadata := NewParser().ParseHandshake(VersionTLS10, message)
	require.NotNil(t, metadata)
	require.GreaterOrEqual(t, shape.ciphers, uint64(len(metadata.CipherSuites)))
	require.Equal(t, shape.extensions, uint64(len(metadata.Extensions)))
	require.Equal(t, shape.protocols, uint64(len(metadata.ALPNProtocols)))
	cost, ok := HandshakeRetentionBytes(message)
	require.True(t, ok)
	owned := uint64(unsafe.Sizeof(types.TLSMetadata{})) + uint64(len(metadata.JA3String)+len(metadata.JA3Fingerprint)+len(metadata.JA4Fingerprint)+len(metadata.SessionID)+len(metadata.SNI))
	owned += 2*(shape.ciphers+shape.extensions+shape.groups+shape.signatures+shape.versions) + shape.points + shape.protocols*uint64(unsafe.Sizeof("")) + shape.protocolBytes
	require.Greater(t, cost, owned)
	require.Equal(t, original, message)
	require.Equal(t, frozenCalculateJA3Result(metadata), metadata.JA3Fingerprint)
}
func frozenCalculateJA3Result(metadata *types.TLSMetadata) string {
	_, hash := frozenCalculateJA3(metadata)
	return hash
}

func TestHandshakeRetentionHandlesEveryTruncatedPrefixAndUnknownMessage(t *testing.T) {
	message := clientHelloFixture(t)[5:]
	for n := 0; n <= len(message); n++ {
		cost, ok := HandshakeRetentionBytes(message[:n])
		require.True(t, ok)
		require.Positive(t, cost)
	}
	unknown := []byte{255, 0, 0, 0}
	cost, ok := HandshakeRetentionBytes(unknown)
	require.True(t, ok)
	require.Positive(t, cost)
	require.NotNil(t, NewParser().ParseHandshake(VersionTLS12, unknown))
}
