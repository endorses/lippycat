package capture

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestIndexedCursorStoresPhysicalFragmentContributors(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6", "IPv6 atomic"} {
		t.Run(family, func(t *testing.T) {
			payload := []byte("a whole UDP message that spans two captured fragments")
			fragments := udpFragmentFrames(t, family != "IPv4", 5060, payload)
			frames := [][]byte{fragments[1], fragments[1], fragments[0]}
			ordinals := []int{0, 2} // Reverse offset order; the retransmission did not contribute.
			if family == "IPv6 atomic" {
				const ipv6AndFragmentHeaders = 48
				atomic := append(append([]byte(nil), fragments[0]...), fragments[1][ipv6AndFragmentHeaders:]...)
				binary.BigEndian.PutUint16(atomic[4:], uint16(len(atomic)-40))
				binary.BigEndian.PutUint16(atomic[42:], 0)
				frames, ordinals = [][]byte{atomic}, []int{0}
			}
			f := multidomainFixture{}
			f.section(binary.BigEndian)
			f.intf(layers.LinkTypeEthernet, 6, 0)
			f.intf(layers.LinkTypeRaw, 9, 7)
			var offsets []int64
			for i, frame := range frames {
				at := f.packet(6, 1, uint64(100+i)*1e9+11, frame)
				f.order.PutUint32(f.raw[at-4:at], uint32(len(frame)+7))
				offsets = append(offsets, at)
			}
			path := multidomainPath(t, f.raw)
			for _, indexed := range []bool{false, true} {
				ctx := t.Context()
				var registry *offline.BackingRegistry
				if indexed {
					registry = sortTestStorage(t, 1<<20).NewBackingRegistry()
					t.Cleanup(func() { require.NoError(t, registry.Close()) })
					ctx = WithOfflineBackings(ctx, registry, offline.BackingSource)
				}
				cursor, err := newOfflineCursor(ctx, offlineTestDevices(t, path)[0], "", 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, cursor.Close()) })
				var observed int
				cursor.onOriginalRecord = func() { observed++ }
				info, err := cursor.Next(ctx)
				require.NoError(t, err)
				require.Equal(t, payload, info.Packet.TransportLayer().LayerPayload())
				require.Equal(t, len(frames), observed)
				require.True(t, info.Provenance.Derived)
				require.EqualValues(t, len(frames)-1, info.Provenance.PhysicalOrdinal)
				_, err = cursor.Next(ctx)
				require.ErrorIs(t, err, io.EOF)
				if !indexed {
					require.Zero(t, info.Provenance.Contributors)
					continue
				}
				var records []offline.FragmentContributor
				require.NoError(t, offline.WalkFragmentContributors(ctx, registry, info.Provenance.Contributors, func(record offline.FragmentContributor) error {
					records = append(records, record)
					return nil
				}))
				require.Len(t, records, len(ordinals))
				for j, ordinal := range ordinals {
					record := records[j]
					require.EqualValues(t, ordinal, record.PhysicalOrdinal)
					require.Equal(t, offsets[ordinal], record.Locator.Offset)
					require.True(t, record.Capture.Timestamp.Equal(time.Unix(int64(107+ordinal), 11)))
					require.Equal(t, len(frames[ordinal]), record.Capture.CaptureLength)
					require.Equal(t, len(frames[ordinal])+7, record.Capture.Length)
					require.Equal(t, 1, record.Capture.InterfaceIndex)
					require.Nil(t, record.Capture.AncillaryData)
					require.Equal(t, layers.LinkTypeRaw, record.LinkType)
					require.Equal(t, info.Provenance.Context, record.Context)
					lease, err := registry.Read(ctx, record.Locator)
					require.NoError(t, err)
					require.Equal(t, frames[ordinal], lease.Bytes)
					require.NoError(t, lease.Close())
				}
			}
		})
	}
}

func TestIPv4FragmentContributorsFollowAdmissionAndRelease(t *testing.T) {
	d, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 3, MaxFragmentsPerDatagram: 3})
	require.NoError(t, err)
	defer d.Close()
	at := time.Unix(100, 0)
	feed := func(id, offset uint16, more bool, payload string, ordinal uint64) (*indexedFragmentObservation, error) {
		t.Helper()
		input := createIPv4Fragment("192.0.2.1", "192.0.2.2", id, offset, more, []byte(payload))
		observation := &indexedFragmentObservation{record: offline.FragmentContributor{PhysicalOrdinal: ordinal}}
		_, err := d.defragIPv4(input, at, "", observation)
		return observation, err
	}
	_, err = feed(1, 0, true, "12345678", 0)
	require.NoError(t, err)
	owner := d.oldest[0]
	require.Len(t, owner.contributors, 1)
	_, err = feed(1, 0, true, "12345678", 1)
	require.NoError(t, err)
	_, err = feed(2, 0, true, "abcdefgh", 2)
	require.Error(t, err)
	require.Len(t, owner.contributors, 1)
	// The IPv4 owner admits identical overlap with a novel suffix.
	_, err = feed(1, 0, true, "12345678abcdefgh", 3)
	require.NoError(t, err)
	group, err := feed(1, 16, false, "x", 4)
	require.NoError(t, err)
	require.Equal(t, []offline.FragmentContributor{{PhysicalOrdinal: 0}, {PhysicalOrdinal: 3}, {PhysicalOrdinal: 4}}, group.completed)
	require.Nil(t, owner.contributors)

	_, err = feed(2, 0, true, "abcdefgh", 5)
	require.NoError(t, err)
	owner = d.oldest[0]
	_, err = feed(2, 0, true, "conflict", 6)
	require.Error(t, err)
	require.Nil(t, owner.contributors)
	_, err = feed(2, 0, true, "abcdefgh", 7)
	require.NoError(t, err)
	owner = d.oldest[0]
	d.AdvanceTime(at.Add(time.Minute))
	require.Nil(t, owner.contributors)
}

func TestIPv6FragmentContributorsFollowAdmissionAndRelease(t *testing.T) {
	d, err := NewIPv6DefragmenterWithConfig(IPv6DefragConfig{MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2})
	require.NoError(t, err)
	defer d.Close()
	at := time.Unix(100, 0)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	feed := func(id uint32, offset uint16, more bool, payload string, ordinal uint64) (*indexedFragmentObservation, error) {
		t.Helper()
		f := mkV6Frag(layers.IPProtocolUDP, offset, more, id, []byte(payload))
		observation := &indexedFragmentObservation{record: offline.FragmentContributor{PhysicalOrdinal: ordinal}}
		_, err := d.defragIPv6(ip, f, at, "", observation)
		return observation, err
	}
	_, err = feed(1, 1, false, "end", 0)
	require.NoError(t, err)
	owner := d.expiry.oldest[0]
	atomic, err := feed(1, 0, false, "atomic", 1)
	require.NoError(t, err)
	require.Equal(t, []offline.FragmentContributor{{PhysicalOrdinal: 1}}, atomic.completed)
	_, err = feed(1, 1, false, "end", 2)
	require.NoError(t, err)
	_, err = feed(2, 0, true, "12345678", 3)
	require.Error(t, err)
	require.Len(t, owner.contributors, 1)
	group, err := feed(1, 0, true, "12345678", 4)
	require.NoError(t, err)
	require.Equal(t, []offline.FragmentContributor{{PhysicalOrdinal: 0}, {PhysicalOrdinal: 4}}, group.completed)
	require.Nil(t, owner.contributors)

	_, err = feed(2, 0, true, "abcdefgh", 5)
	require.NoError(t, err)
	owner = d.expiry.oldest[0]
	_, err = feed(2, 0, true, "conflict", 6)
	require.Error(t, err)
	require.True(t, owner.poisoned)
	require.Nil(t, owner.contributors)
	d.AdvanceTime(at.Add(time.Minute))
	_, err = feed(2, 0, true, "abcdefgh", 7)
	require.NoError(t, err)
	owner = d.expiry.oldest[0]
	d.Close()
	require.Nil(t, owner.contributors)
}
