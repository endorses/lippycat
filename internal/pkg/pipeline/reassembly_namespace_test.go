package pipeline

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type engineNamespaceContext struct{ namespace string }

func (c engineNamespaceContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}
}
func (c engineNamespaceContext) ReassemblyNamespace() string { return c.namespace }
func TestReassemblyEngineCloseStreamNamespacesAndLifecycle(t *testing.T) {
	f := &testReassemblyFactory{}
	e := NewReassemblyEngine(f, ReassemblyConfig{ShardCount: 4})
	t.Cleanup(func() { require.NoError(t, e.Close()) })
	env := serializedTCPEnvelope(t, time.Unix(100, 0), 17, SourcePCAPReplay)
	for _, ns := range []string{"target", "other"} {
		require.NoError(t, e.AssembleWithContext(env, engineNamespaceContext{ns}))
	}
	packet := env.Packet()
	network := packet.NetworkLayer().NetworkFlow()
	transport := packet.TransportLayer().TransportFlow()
	found, err := e.CloseStream(network, transport, "missing")
	require.NoError(t, err)
	require.False(t, found)
	require.Zero(t, f.completed.Load())
	var retired atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found, err := e.CloseStream(network.Reverse(), transport.Reverse(), "target")
			if err != nil {
				t.Errorf("targeted retirement: %v", err)
			}
			if found {
				retired.Add(1)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, retired.Load())
	require.EqualValues(t, 1, f.completed.Load())
	found, err = e.CloseStream(network, transport, "other")
	require.NoError(t, err)
	require.True(t, found)
	require.EqualValues(t, 2, f.completed.Load())
	require.NoError(t, e.Close())
	found, err = e.CloseStream(network, transport, "other")
	require.ErrorIs(t, err, ErrReassemblyClosed)
	require.False(t, found)
}
