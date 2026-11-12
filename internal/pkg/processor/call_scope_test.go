//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestScopedCallCodecPreservesUntrustedOriginalIdentity(t *testing.T) {
	for _, scope := range []string{"live", "replay/first", "replay/a:b/é.\x00"} {
		for _, original := range []string{"", "same-call", "rtp-synthetic", "a.b/:é\x00", scopedCallKey("live", "forged")} {
			key := scopedCallKey(scope, original)
			require.Equal(t, strings.HasPrefix(original, "rtp-"), strings.HasPrefix(key, "rtp-"))
			gotScope, gotOriginal, ok := splitScopedCallKey(key)
			require.True(t, ok)
			require.Equal(t, scope, gotScope)
			require.Equal(t, original, gotOriginal)
			require.Equal(t, original, displayScopedCallID(key))
			require.NotEqual(t, key, scopedCallKey("replay/other", original))
		}
	}
	for _, bad := range []string{"plain-call", scopedCallPrefix, scopedCallPrefix + "!!..", scopedCallKey("replay/", "call"), scopedCallKey("unknown", "call")} {
		_, _, ok := splitScopedCallKey(bad)
		require.False(t, ok, bad)
	}
}

func TestSessionCaptureScopeClosesOnlyMatchingWritersWithoutCompletion(t *testing.T) {
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir, cfg.FilePattern = true, t.TempDir(), "{callid}.pcap"
	var complete []CallMetadata
	cfg.OnCallComplete = func(meta CallMetadata) { complete = append(complete, meta) }
	writer, err := NewPcapWriterManager(cfg)
	require.NoError(t, err)
	session := newSessionOutputManager(writer, nil)
	t.Cleanup(func() { require.NoError(t, session.Close()) })
	require.NoError(t, session.SetCallIDDisplay(displayScopedCallID))
	require.Nil(t, cfg.CallIDDisplay, "presentation setup must not mutate caller configuration")
	keys := []string{scopedCallKey("replay/one", "same-call"), scopedCallKey("replay/two", "same-call"), scopedCallKey("live", "same-call")}
	paths := make(map[string]string)
	var reasons []CallFinalizationReason
	writer.SetBeforeFinalize(func(_ string, why CallFinalizationReason) { reasons = append(reasons, why) })
	for i, key := range keys {
		require.NoError(t, session.WritePacket(key, "alice", "bob", time.Unix(100, 0), []byte{byte(i), 2, 3}, layers.LinkTypeEthernet, false))
		paths[key] = writer.writers[key].sipFilePath
		require.Contains(t, filepath.Base(paths[key]), "same-call")
		require.NotContains(t, filepath.Base(paths[key]), scopedCallPrefix)
	}
	require.Len(t, writer.writers, 3, "presentation never merges internal identities")
	require.NotEqual(t, paths[keys[0]], paths[keys[1]])
	require.NotEqual(t, paths[keys[0]], paths[keys[2]])
	require.NotEqual(t, paths[keys[1]], paths[keys[2]])
	require.Error(t, session.SetCallIDDisplay(nil), "display is immutable after admission")
	require.NoError(t, session.FinishCaptureScope("replay/one"))
	require.NoError(t, session.FinishCaptureScope("replay/one"), "scope settlement is idempotent")
	require.Equal(t, []CallFinalizationReason{CallFinalizationCaptureEnd}, reasons)
	require.Empty(t, complete, "capture EOF must not manufacture protocol completion")
	require.Len(t, writer.writers, 2)
	require.Contains(t, writer.writers, keys[1])
	require.Contains(t, writer.writers, keys[2])
	firstData, err := os.ReadFile(paths[keys[0]])
	require.NoError(t, err)
	require.NoError(t, session.WritePacket(keys[2], "alice", "bob", time.Unix(101, 0), []byte{4, 5}, layers.LinkTypeEthernet, false))
	require.NoError(t, session.FinishCaptureScope("replay/two"))
	_, err = writer.FinalizeCall(keys[2], CallFinalizationProtocolComplete)
	require.NoError(t, err)
	require.Len(t, complete, 1)
	require.Equal(t, "same-call", complete[0].CallID, "external completion hook receives original identity")
	after, err := os.ReadFile(paths[keys[0]])
	require.NoError(t, err)
	require.Equal(t, firstData, after, "later scopes never modify finalized artifacts")
	files, err := os.ReadDir(cfg.OutputDir)
	require.NoError(t, err)
	require.Len(t, files, 3)
	for _, file := range files {
		require.True(t, strings.Contains(file.Name(), "same-call"))
	}
}
