package packetview

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFragmentOriginalsOwnFramingAndRejectInvalidGroups(t *testing.T) {
	at := time.Unix(-15, 123).UTC()
	original := FragmentRecord{Data: []byte{7, 8, 9}, Capture: gopacket.CaptureInfo{CaptureLength: 3, Length: 15, Timestamp: at, AncillaryData: []any{"private backend"}}, LinkType: layers.LinkTypeRaw, TimestampKnown: true}
	records := []FragmentRecord{original, original}
	records[1].PhysicalOrdinal = 4
	group, err := NewFragmentOriginals(records)
	require.NoError(t, err)
	require.Equal(t, 2, group.Len())
	clear(original.Data)
	b, link, ci, o, known := group.Record(1)
	require.Equal(t, []byte{7, 8, 9}, b)
	require.EqualValues(t, 4, o)
	require.Equal(t, layers.LinkTypeRaw, link)
	require.True(t, known)
	require.Equal(t, at, ci.Timestamp)
	require.Nil(t, ci.AncillaryData)
	require.Equal(t, len(b), cap(b))
	for _, alter := range []func(*FragmentRecord){
		func(r *FragmentRecord) { r.PhysicalOrdinal = 0 },
		func(r *FragmentRecord) { r.LinkType = layers.LinkTypeEthernet },
		func(r *FragmentRecord) { r.Capture.InterfaceIndex = 5 },
		func(r *FragmentRecord) { r.Capture.CaptureLength = 2 },
		func(r *FragmentRecord) { r.Capture.Length = 1 },
		func(r *FragmentRecord) { r.Data = nil },
	} {
		candidate := records[1]
		alter(&candidate)
		_, err := NewFragmentOriginals([]FragmentRecord{records[0], candidate})
		require.Error(t, err)
	}
}
