package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSourceOrderFragmentOriginalsSurviveNestedNormalization(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			inner := multidomainUDP(t, layers.LinkTypeEthernet, 5060, "physical group over a fragmented outer VXLAN datagram")
			vxlan := append([]byte{0x08, 0, 0, 0, 0, 0, 9, 0}, inner...)
			fragments := udpFragmentFrames(t, ip6, 4789, vxlan)
			// Captured link padding belongs to the physical record. The IP
			// reconstruction only owns the declared IP payload.
			fragments[0] = append(fragments[0], 0xaa, 0xbb)
			f := multidomainFixture{}
			f.section(binary.BigEndian)
			f.intf(layers.LinkTypeEthernet, 6, 0)
			f.intf(layers.LinkTypeRaw, 9, 0)
			frames := [][]byte{fragments[1], fragments[1], fragments[0]}
			times := []uint64{100e9 + 15, 101e9, 99e9 + 9}
			for i, frame := range frames {
				at := f.packet(6, 1, times[i], frame)
				f.order.PutUint32(f.raw[at-4:at], uint32(len(frame)+i+1))
			}
			path := multidomainPath(t, f.raw)
			opts := CaptureOptions{ReassembleIPFragments: true}
			var legacy, owned []PacketInfo
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", opts, sourceIntegrationCollect(&legacy)))
			require.Len(t, legacy, 1)
			require.Nil(t, legacy[0].FragmentOriginalRecords())
			opts.RetainFragmentOriginals = true
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", opts, sourceIntegrationCollect(&owned)))
			require.NoError(t, os.Remove(path))
			require.Len(t, owned, 1)
			info := owned[0]
			require.Equal(t, inner, info.Packet.Data())
			require.Equal(t, legacy[0].Packet.Data(), info.Packet.Data())
			require.Nil(t, info.OriginalRecord())
			require.Nil(t, info.Provenance.ViewRecipe)
			g := info.FragmentOriginalRecords()
			require.Equal(t, 2, g.Len())
			require.Same(t, g, (PacketInfo{Packet: info.Packet}).FragmentOriginalRecords())
			for i, ordinal := range []int{0, 2} {
				data, link, ci, o, known := g.Record(i)
				require.True(t, known)
				require.Equal(t, layers.LinkTypeRaw, link)
				require.EqualValues(t, ordinal, o)
				require.Equal(t, frames[ordinal], data)
				require.Equal(t, len(data), cap(data))
				require.Equal(t, len(data)+ordinal+1, ci.Length)
				require.Equal(t, len(data), ci.CaptureLength)
				require.Equal(t, 1, ci.InterfaceIndex)
				require.EqualValues(t, times[ordinal], ci.Timestamp.UnixNano())
				require.Nil(t, ci.AncillaryData)
			}
			want := uint64(len(info.Packet.Data()) + len(g.Data()))
			pb := manualPayloadBuffer(t, 1, 1, 2*want)
			pb.forwardingPayload = payloadbudget.New(want)
			queued, err := pb.reserveForwardingPayload(t.Context(), info, false)
			require.NoError(t, err)
			queued, err = pb.reserveInputPayload(t.Context(), queued, true, false)
			require.NoError(t, err)
			require.Equal(t, want, pb.Snapshot().InputPayloadBytes)
			require.Equal(t, want, pb.forwardingPayload.Snapshot().Bytes)
			// A second reference to the packed group shares exactly its one
			// allocation, even if it is the only backing that reference uses.
			ref, err := pb.forwardingPayload.TryAcquire(g, nil)
			require.NoError(t, err)
			queued.releaseInputPayload()
			queued.ReleaseForwardingPayload()
			require.EqualValues(t, len(g.Data()), pb.forwardingPayload.Snapshot().Bytes)
			ref.Release()
			require.Zero(t, pb.Snapshot().InputPayloadBytes)
			require.Zero(t, pb.forwardingPayload.Snapshot().Bytes)
		})
	}
}

func TestSourceOrderFragmentOriginalsMissingPhysicalTime(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{1}, 32))
	f := multidomainFixture{}
	f.section(binary.BigEndian)
	f.intf(layers.LinkTypeRaw, 9, 0)
	f.packet(6, 0, 120e9, frames[0])
	f.packet(3, 0, 0, frames[1])
	var packets []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true}, sourceIntegrationCollect(&packets)))
	require.Len(t, packets, 1)
	g := packets[0].FragmentOriginalRecords()
	require.Equal(t, 2, g.Len())
	_, _, _, _, known := g.Record(0)
	require.True(t, known)
	_, _, ci, _, known := g.Record(1)
	require.False(t, known)
	require.True(t, ci.Timestamp.IsZero())
	require.True(t, packets[0].Packet.Metadata().Timestamp.Equal(time.Unix(120, 0)))
}

// Two independent source cursors contend for the identical producer-wide
// extent. Closing or cancelling an unfinished predecessor releases its charge.
func TestFragmentOriginalsSharedAcrossFamiliesAndReleased(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			makeCursor := func(ip6 bool, budget *fragmentOriginalBudget) *offlineCursor {
				parts := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{0xaa}, 32))
				// Return a whole packet while the first fragment is still retained.
				marker := multidomainUDP(t, layers.LinkTypeRaw, 2222, "marker")
				path := sourceIntegrationFrames(t, layers.LinkTypeRaw, [][]byte{parts[0], parts[0], marker, parts[1]})
				cursor, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
				require.NoError(t, err)
				cursor.originalBudget = budget
				t.Cleanup(func() { require.NoError(t, cursor.Close()) })
				return cursor
			}
			budget := &fragmentOriginalBudget{limit: offlineMaxFragmentBytes}
			first := makeCursor(ip6, budget)
			_, err := first.Next(t.Context())
			require.NoError(t, err)
			charge := budget.used
			require.Positive(t, charge)
			budget.limit = charge
			second := makeCursor(!ip6, budget)
			_, err = second.Next(t.Context())
			require.ErrorContains(t, err, "physical fragment backing capacity")
			require.Equal(t, charge, budget.used)
			require.NoError(t, second.Close())
			require.Equal(t, charge, budget.used)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = first.Next(ctx)
			require.ErrorIs(t, err, context.Canceled)
			require.NoError(t, first.Close())
			require.Zero(t, budget.used)
			budget.limit = offlineMaxFragmentBytes
			last := makeCursor(!ip6, budget)
			_, err = last.Next(t.Context())
			require.NoError(t, err)
			group, err := last.Next(t.Context())
			require.NoError(t, err)
			require.Equal(t, 2, group.FragmentOriginalRecords().Len())
			require.Zero(t, budget.used)
			_, err = last.Next(t.Context())
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestSourceOrderFragmentOriginalsCannotCrossFileOrSection(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			parts := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{1}, 32))
			first := sourceIntegrationFrames(t, layers.LinkTypeRaw, parts[:1])
			f := multidomainFixture{}
			section := func() { f.section(binary.BigEndian); f.intf(layers.LinkTypeRaw, 9, 0) }
			section()
			f.packet(6, 0, 100e9, parts[1])
			section()
			f.packet(6, 0, 101e9, parts[0])
			// A later record expires the incomplete section-local datagram.
			f.packet(6, 0, 3600e9, parts[1])
			f.packet(6, 0, 3601e9, parts[0])
			var rows []PacketInfo
			opts := CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true}
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{first, multidomainPath(t, f.raw)}, "", opts, sourceIntegrationCollect(&rows)))
			require.Len(t, rows, 1)
			require.EqualValues(t, 1, rows[0].SourceIndex)
			require.EqualValues(t, 1, rows[0].Provenance.Context.SectionID)
			group := rows[0].FragmentOriginalRecords()
			require.Equal(t, 2, group.Len())
			for i, want := range []int{1, 0} {
				b, _, _, ord, _ := group.Record(i)
				require.Equal(t, parts[want], b)
				require.EqualValues(t, i+2, ord)
			}
		})
	}
}

func TestPhysicalFragmentOverlapReleasesBacking(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			parts := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{2}, 32))
			conflict := append([]byte(nil), parts[0]...)
			conflict[len(conflict)-1] ^= 1
			path := sourceIntegrationFrames(t, layers.LinkTypeRaw, [][]byte{parts[0], conflict})
			cursor, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
			require.NoError(t, err)
			defer func() { require.NoError(t, cursor.Close()) }()
			budget := &fragmentOriginalBudget{limit: offlineMaxFragmentBytes}
			cursor.originalBudget = budget
			_, err = cursor.Next(t.Context())
			require.Error(t, err)
			require.Zero(t, budget.used)
			if ip6 {
				require.EqualValues(t, 1, cursor.ip6.Snapshot().PoisonedDatagrams)
			} else {
				require.Zero(t, cursor.ip4.Snapshot().InFlightDatagrams)
			}
		})
	}
}
