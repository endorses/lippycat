package capture

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVerifyLiveFragmentScopeWithoutFileFacts(t *testing.T) {
	parts := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{7}, 64))
	for i, frame := range parts {
		parts[i] = espCacheVLAN(t, fragmentEthernet(t, frame, false).Data(), 101)
	}
	info := verificationReplay(t, [][]byte{parts[1], parts[0]}, layers.LinkTypeEthernet, false)
	records := verificationRecords(info.FragmentOriginalRecords())
	records[1].Capture.Timestamp, records[1].TimestampKnown = time.Time{}, false
	legacyOwner, err := packetview.NewLiveFragmentOriginals(records, 7)
	require.NoError(t, err)
	_, err = DeriveLiveFragmentRecipe(legacyOwner, info.Packet.Data(), info.LinkType)
	require.ErrorContains(t, err, "no live capture owner")
	group, err := packetview.NewLiveFragmentOriginalsOnHandle(records, 7, 0)
	require.NoError(t, err)
	scope, err := VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil)
	require.NoError(t, err)
	tag, err := observationscope.NewVLANLayer(0x8100, 101)
	require.NoError(t, err)
	require.Equal(t, observationscope.Facts{IPVersion: observationscope.IPv4, EncapsulationKnown: true, Layers: []observationscope.Layer{tag}}, scope.Facts())
	records[1].Capture.Timestamp = time.Unix(1, 0)
	group, err = packetview.NewLiveFragmentOriginalsOnHandle(records, 7, 0)
	require.NoError(t, err)
	_, err = VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil)
	require.ErrorContains(t, err, "unavailable physical capture time must remain zero")
}
