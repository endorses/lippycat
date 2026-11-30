package offline

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFragmentContributorPagesKeepPhysicalOrderAndFacts(t *testing.T) {
	_, registry, path := backingFixture(t)
	records := make([]FragmentContributor, (64<<10)/contributorRecordBytes+2)
	payload := []byte("original")
	require.NoError(t, os.WriteFile(path, bytes.Repeat(payload, len(records)), 0600))
	source, err := registry.Open(t.Context(), path, 1, BackingSource, false)
	require.NoError(t, err)
	require.NoError(t, source.Close())
	locator, err := registry.Locator(source.ID, 0, []byte("original"))
	require.NoError(t, err)
	first := FragmentContributor{
		Locator: locator, LinkType: layers.LinkTypeLinuxSLL2,
		Capture: gopacket.CaptureInfo{Timestamp: time.Time{}, CaptureLength: 8, Length: 13, InterfaceIndex: 2},
		Context: CaptureContext{Format: CaptureFormatPCAPNG, ByteOrder: CaptureBigEndian, TimestampResolutionBase: 2, TimestampResolutionExponent: 17, TimestampOffset: -7, SectionID: 3, InterfaceID: 2, LinkType: uint32(layers.LinkTypeLinuxSLL2), Snaplen: 512, TimestampMissing: true},
	}
	for i := range records {
		records[i] = first
		records[i].Locator.Offset = int64(i * len(payload))
		records[i].PhysicalOrdinal = uint64(i * 2)
		if i != 0 {
			records[i].Capture.Timestamp = time.Unix(18000000000-int64(i), int64(i)).UTC()
			records[i].Context.TimestampMissing = false
		}
	}

	group, err := StoreFragmentContributors(t.Context(), registry, 1, records)
	require.NoError(t, err)
	require.Positive(t, group.Offset, "the first page links to an earlier stored page")
	count := 0
	err = WalkFragmentContributors(t.Context(), registry, group, func(record FragmentContributor) error {
		require.Equal(t, records[count], record)
		count++
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, len(records), count)

	stop := errors.New("stop writing export")
	err = WalkFragmentContributors(t.Context(), registry, group, func(FragmentContributor) error { return stop })
	require.ErrorIs(t, err, stop)
	require.Zero(t, registry.leases)
	ctx, cancel := context.WithCancel(t.Context())
	err = WalkFragmentContributors(ctx, registry, group, func(FragmentContributor) error { cancel(); return nil })
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, registry.leases)

	_, err = StoreFragmentContributors(t.Context(), registry, 0, records)
	require.ErrorIs(t, err, ErrInvalidLocator, "another argument cannot claim these records")
	records[1].Context.SectionID++
	_, err = StoreFragmentContributors(t.Context(), registry, 1, records)
	require.ErrorContains(t, err, "capture scope")
	records[1].Context.SectionID--
	records[2], records[3] = records[3], records[2]
	_, err = StoreFragmentContributors(t.Context(), registry, 1, records)
	require.ErrorContains(t, err, "physical order")
	group.Digest[0] ^= 1
	require.Error(t, WalkFragmentContributors(t.Context(), registry, group, func(FragmentContributor) error {
		t.Fatal("visitor received facts from damaged contributor page")
		return nil
	}))
}
