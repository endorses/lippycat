package capture

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
)

// Assemble differently typed records under a single interface, retaining the
// independent framing fixture's timestamp conversion and missing-time marker.
func syntheticTimeFixture(t *testing.T, order binary.ByteOrder, types []uint32, ticks []uint64, offset int64) string {
	t.Helper()
	require.Len(t, ticks, len(types))
	resolution := byte(0)
	raw := readerTestNGCapture(order, &resolution, offset, 1, 6, nil, 60)
	for i, typ := range types {
		record := readerTestNGCapture(order, &resolution, offset, 1, typ, []uint64{ticks[i]}, 60)
		for pos := 0; pos < len(record); {
			size := int(order.Uint32(record[pos+4:]))
			if order.Uint32(record[pos:]) == typ {
				raw = append(raw, record[pos:pos+size]...)
			}
			pos += size
		}
	}
	path := filepath.Join(t.TempDir(), "synthetic.pcapng")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	return path
}

func TestOfflineSourceMissingTimeUsesPassHighWaterAndPreservesPhysicalFacts(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		// An actual timed Go-zero record must be distinguished from a missing one.
		// The negative interface offset makes tick zero represent year 1.
		const zeroOffset = int64(-62135596800)
		first := syntheticTimeFixture(t, order, []uint32{3, 6, 3, 6, 3, 6, 3}, []uint64{0, 0, 0, 62135596820, 0, 62135596810, 0}, zeroOffset)
		second := syntheticTimeFixture(t, order, []uint32{3}, []uint64{0}, 123)
		want := []time.Time{{}, time.Unix(zeroOffset, 0).UTC(), time.Unix(zeroOffset, 0).UTC(), time.Unix(20, 0).UTC(), time.Unix(20, 0).UTC(), time.Unix(10, 0).UTC(), time.Unix(20, 0).UTC(), time.Unix(20, 0).UTC()}
		missing := []bool{true, false, true, false, true, false, true, true}
		for pass := 0; pass < 2; pass++ {
			var got []PacketInfo
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{first, second}, "", CaptureOptions{SourceNodeID: "synthetic-test"}, sourceIntegrationCollect(&got)))
			require.Len(t, got, len(want))
			for i, packet := range got {
				require.True(t, packet.Packet.Metadata().Timestamp.Equal(want[i]), "record %d effective timestamp: %v, want %v", i, packet.Packet.Metadata().Timestamp, want[i])
				provenance := packet.Provenance
				require.NotNil(t, provenance)
				require.Equal(t, missing[i], provenance.Context.TimestampMissing)
				require.Equal(t, packet.Packet.Metadata().CaptureInfo, provenance.EffectiveCapture)
				original := packet.OriginalRecord()
				require.NotNil(t, original)
				require.Equal(t, original.CaptureInfo().Timestamp, provenance.OriginalCapture.Timestamp)
				if missing[i] {
					require.True(t, provenance.OriginalCapture.Timestamp.IsZero(), "physical timestamp must remain missing")
				} else {
					require.True(t, provenance.OriginalCapture.Timestamp.Equal(want[i]), "timed record stays unchanged")
				}
				require.Equal(t, provenance.OriginalCapture.CaptureLength, provenance.EffectiveCapture.CaptureLength)
				require.Equal(t, provenance.OriginalCapture.Length, provenance.EffectiveCapture.Length)
				require.Equal(t, provenance.OriginalCapture.InterfaceIndex, provenance.EffectiveCapture.InterfaceIndex)
			}
		}
	}
}

func TestOfflineSyntheticZeroEstablishesEffectiveObservationHighWater(t *testing.T) {
	const offset = int64(-62135596801) // One second before Go zero, representable in PCAPNG.
	for _, initialMissing := range []bool{false, true} {
		types := []uint32{6, 3}
		if initialMissing {
			types = append([]uint32{3}, types...)
		}
		path := syntheticTimeFixture(t, binary.LittleEndian, types, make([]uint64, len(types)), offset)
		var got []PacketInfo
		require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{}, sourceIntegrationCollect(&got)))
		require.Len(t, got, len(types))
		retained := time.Unix(offset, 0).UTC()
		if initialMissing {
			retained = time.Time{}
		}
		clock := observationclock.NewReplay()
		for i, packet := range got {
			require.True(t, packet.ObservationTimeKnown, "known effective retention time is independent of physical timestamp availability")
			require.True(t, packet.ObservationTime.Equal(retained))
			clock.Advance(packet.ObservationTime)
			require.True(t, clock.Now().Equal(retained), "capture admission and actual owner high-water must agree")
			missing := types[i] == 3
			require.Equal(t, missing, packet.Provenance.Context.TimestampMissing)
			if missing {
				require.True(t, packet.Provenance.OriginalCapture.Timestamp.IsZero())
				require.True(t, packet.Packet.Metadata().Timestamp.Equal(retained))
			} else {
				require.True(t, packet.Provenance.OriginalCapture.Timestamp.Equal(time.Unix(offset, 0)))
				require.True(t, packet.Packet.Metadata().Timestamp.Equal(time.Unix(offset, 0)), "backward physical/effective timestamp remains unchanged")
			}
		}
	}
}
