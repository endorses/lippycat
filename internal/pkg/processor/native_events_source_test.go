//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

// Independent PCAPNG blocks preserve seconds+signed interface offset rather
// than passing the desired wide timestamp through a nanosecond writer first.
func nativeTimeSourceFile(t *testing.T, at time.Time, missing bool) string {
	t.Helper()
	frame := monitorModeDNSBatch(t).Envelopes[0].Data
	var output bytes.Buffer
	block := func(kind uint32, body []byte) {
		size := 12 + len(body)
		raw := make([]byte, size)
		binary.LittleEndian.PutUint32(raw, kind)
		binary.LittleEndian.PutUint32(raw[4:], uint32(size))
		copy(raw[8:], body)
		binary.LittleEndian.PutUint32(raw[size-4:], uint32(size))
		output.Write(raw)
	}
	section := make([]byte, 16)
	binary.LittleEndian.PutUint32(section, 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(section[4:], 1)
	binary.LittleEndian.PutUint64(section[8:], ^uint64(0))
	block(0x0a0d0d0a, section)
	intf := make([]byte, 8)
	binary.LittleEndian.PutUint16(intf, 1)
	binary.LittleEndian.PutUint32(intf[4:], 65535)
	resolution := make([]byte, 8)
	binary.LittleEndian.PutUint16(resolution, 9)
	binary.LittleEndian.PutUint16(resolution[2:], 1) // decimal seconds
	intf = append(intf, resolution...)
	offset := make([]byte, 12)
	binary.LittleEndian.PutUint16(offset, 14)
	binary.LittleEndian.PutUint16(offset[2:], 8)
	binary.LittleEndian.PutUint64(offset[4:], uint64(at.Unix()))
	intf = append(intf, offset...)
	intf = append(intf, make([]byte, 4)...)
	block(1, intf)
	header := 20
	kind := uint32(6)
	if missing {
		header = 4
		kind = 3
	}
	body := make([]byte, header+(len(frame)+3)&^3)
	if missing {
		binary.LittleEndian.PutUint32(body, uint32(len(frame)))
	} else {
		binary.LittleEndian.PutUint32(body[12:], uint32(len(frame)))
		binary.LittleEndian.PutUint32(body[16:], uint32(len(frame)))
	}
	copy(body[header:], frame)
	block(kind, body)
	path := filepath.Join(t.TempDir(), "native-timestamp.pcapng")
	require.NoError(t, os.WriteFile(path, output.Bytes(), 0600))
	return path
}

func TestNativeFiniteLocalSourceFeedsExactTimesIntoProcessorEvents(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      time.Time
		missing bool
	}{
		{"wide year2500", time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), false},
		{"initial untimed Gozero", time.Time{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "native-source", ListenAddr: "127.0.0.1:0", EventQueueSize: 32})
			require.NoError(t, err)
			sink := nativeTimeProcessor(t, p)
			path := nativeTimeSourceFile(t, tc.at, tc.missing)
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{path}, ProcessorID: p.config.ProcessorID, BatchSize: 1, BatchBuffer: 2, BufferSize: 4})
			p.SetPacketSource(local)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- local.Start(ctx) }()
			completed := false
			t.Cleanup(func() {
				cancel()
				if !completed {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("finite native source did not join")
					}
				}
			})
			records := 0
		loop:
			for {
				select {
				case batch, open := <-local.Batches():
					if !open {
						break loop
					}
					for _, e := range batch.Envelopes {
						records++
						require.True(t, tc.at.Equal(e.CaptureTime))
						require.NotNil(t, e.Source.PacketProvenance)
						require.Equal(t, tc.missing, e.Source.PacketProvenance.Context.TimestampMissing)
					}
					p.processBatch(batch)
				case <-time.After(5 * time.Second):
					t.Fatal("finite native source did not drain")
				}
			}
			select {
			case err := <-done:
				completed = true
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("finite native source did not return")
			}
			require.Equal(t, 1, records)
			require.EqualValues(t, 1, local.Stats().PacketsCaptured)
			require.Zero(t, local.Stats().PacketsDropped)
			require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
			p.eventRuntime.EOF()
			require.NoError(t, p.eventDispatcher.Close(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			dns := 0
			for _, event := range sink.events {
				if event.Kind() == events.KindDNS {
					dns++
					require.True(t, tc.at.Equal(event.Envelope().Timestamp), "native source timestamp changed: %v", event.Envelope().Timestamp)
				}
			}
			require.Equal(t, 1, dns)
		})
	}
}
