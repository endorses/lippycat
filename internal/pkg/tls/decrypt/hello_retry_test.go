//go:build cli || hunter || tap || tui || all

package decrypt

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/tls/keylog"
	"github.com/stretchr/testify/require"
)

func TestHelloRetryAwaitsFinalServerHello(t *testing.T) {
	store := keylog.NewStore(keylog.DefaultStoreConfig())
	defer store.Stop()
	manager := NewSessionManager(DefaultSessionManagerConfig(), store)
	defer manager.Stop()
	random, err := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	require.NoError(t, err)
	body := binary.BigEndian.AppendUint16(nil, VersionTLS12)
	body = append(body, random...)
	body = append(body, 0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4)
	fragment := append([]byte{2, 0, 0, byte(len(body))}, body...)
	retry := &Record{ContentType: ContentTypeHandshake, Version: VersionTLS12, Fragment: fragment}
	require.NoError(t, manager.ProcessServerHello("server-only-retry", retry))
	require.Nil(t, manager.GetSession("server-only-retry"), "a retry alone must not create completed server state")
	flow := "192.0.2.1:12345-192.0.2.2:443"
	first := addLookupClientHello(t, manager, flow, 1)
	require.NoError(t, manager.ProcessServerHello(flow, retry))
	pending := manager.GetSession(flow)
	require.True(t, pending.HasClientHello)
	require.False(t, pending.HasServerHello)
	require.Zero(t, pending.ServerRandom)
	require.Zero(t, pending.CipherSuite)
	require.Equal(t, first, pending.ClientRandom)
	second := addLookupClientHello(t, manager, flow, 2)
	final := &Record{ContentType: ContentTypeHandshake, Version: VersionTLS12, Fragment: append([]byte(nil), fragment...)}
	final.Fragment[6] ^= 1 // Different random is an ordinary ServerHello.
	require.NoError(t, manager.ProcessServerHello(flow, final))
	completed := manager.GetSession(flow)
	require.True(t, completed.HasServerHello)
	require.Equal(t, second, completed.ClientRandom)
	require.Equal(t, final.Fragment[6:38], completed.ServerRandom[:])
	require.EqualValues(t, 0x1301, completed.CipherSuite)
	require.EqualValues(t, VersionTLS13, completed.Version)
}
