package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func smallReaderLimits() OfflineReaderLimits {
	l := DefaultOfflineReaderLimits()
	l.MaxPacketBytes = 128
	l.MaxRecordBytes = 512
	l.MaxInterfaces = 4
	l.MaxReaderBytes = 2 << 20
	return l
}
func readerBytes(ctx context.Context) uint64 {
	b := offlineReaderBudgetFromContext(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
func openLimitedCursor(t *testing.T, ctx context.Context, raw []byte) (*offlineCursor, error) {
	t.Helper()
	return newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(multidomainPath(t, raw)), "", 0)
}

func TestOfflineReaderLimitsValidateAndFreeze(t *testing.T) {
	l := DefaultOfflineReaderLimits()
	_, err := l.Resolve()
	require.NoError(t, err)
	for _, mutate := range []func(*OfflineReaderLimits){
		func(l *OfflineReaderLimits) { l.MaxPacketBytes = 0 }, func(l *OfflineReaderLimits) { l.MaxTempBytes = 0 }, func(l *OfflineReaderLimits) { l.MaxFiles = 0 }, func(l *OfflineReaderLimits) { l.MaxInterfaces = 0 },
		func(l *OfflineReaderLimits) { l.MaxRecordBytes = l.MaxPacketBytes + 15 }, func(l *OfflineReaderLimits) { l.MaxReaderBytes = l.MaxRecordBytes - 1 }, func(l *OfflineReaderLimits) { l.MaxReaderBytes = l.MaxRecordBytes }, func(l *OfflineReaderLimits) { l.MaxPacketBytes = ^uint64(0) },
	} {
		bad := l
		mutate(&bad)
		_, err := bad.Resolve()
		require.Error(t, err)
	}
	ctx, err := WithOfflineReaderLimits(t.Context(), l)
	require.NoError(t, err)
	options := CaptureOptions{OfflineReaderLimits: &l}.Clone()
	l.MaxFiles = 1
	require.Equal(t, DefaultOfflineMaxFiles, options.OfflineReaderLimits.MaxFiles)
	require.Equal(t, DefaultOfflineMaxFiles, offlineFileLimitFromContext(ctx))
	_, err = WithOfflineReaderLimits(ctx, l)
	require.Error(t, err)
	same, err := WithOfflineReaderLimits(ctx, *options.OfflineReaderLimits)
	require.NoError(t, err)
	require.Equal(t, ctx, same)
	limit, err := OfflineSourceArgumentLimit(nil)
	require.NoError(t, err)
	require.EqualValues(t, MaxOfflineSources, limit)
}

func TestOfflineReaderInterfaceLimitCannotBeBroadenedBySiblingContext(t *testing.T) {
	parent := withOfflineInterfaceBudget(t.Context())
	strict := smallReaderLimits()
	strict.MaxInterfaces = 1
	first, err := WithOfflineReaderLimits(parent, strict)
	require.NoError(t, err)
	broader := strict
	broader.MaxInterfaces = 2
	second, err := WithOfflineReaderLimits(parent, broader)
	require.NoError(t, err)
	a := &checkedNGReader{interfaceBudget: offlineInterfaceBudgetFromContext(first), readerBudget: offlineReaderBudgetFromContext(first)}
	b := &checkedNGReader{interfaceBudget: offlineInterfaceBudgetFromContext(second), readerBudget: offlineReaderBudgetFromContext(second)}
	require.Same(t, a.interfaceBudget, b.interfaceBudget)
	require.NoError(t, a.reserveInterface())
	require.ErrorContains(t, b.reserveInterface(), "interface limit")
	a.releaseInterfaces()
	require.NoError(t, b.reserveInterface())
	b.releaseInterfaces()
	require.Zero(t, a.interfaceBudget.used)
}

func TestOfflineReaderPacketLimitAppliesToPCAPNGAndGZIPBeforeAllocation(t *testing.T) {
	for _, ng := range []bool{false, true} {
		for _, compressed := range []bool{false, true} {
			l := smallReaderLimits()
			ctx, err := WithOfflineReaderLimits(t.Context(), l)
			require.NoError(t, err)
			valid := multidomainUDP(t, layers.LinkTypeRaw, 2000, "accepted")
			raw := provenanceCapture(t, layers.LinkTypeRaw, [][]byte{valid, bytes.Repeat([]byte{1}, 129)}, ng, compressed)
			c, err := openLimitedCursor(t, ctx, raw)
			require.NoError(t, err)
			_, err = c.Next(ctx)
			require.NoError(t, err)
			_, err = c.Next(ctx)
			require.ErrorContains(t, err, "max_packet_bytes")
			require.LessOrEqual(t, readerBytes(ctx), l.MaxReaderBytes)
			require.NoError(t, c.Close())
			require.Zero(t, readerBytes(ctx))
		}
	}
}

func TestOfflineReaderAggregateMemoryAndInterfaceAdmission(t *testing.T) {
	for _, axis := range []string{"memory", "interfaces"} {
		t.Run(axis, func(t *testing.T) {
			l := smallReaderLimits()
			l.MaxInterfaces = 2
			baseline, err := l.workspaceBytes()
			require.NoError(t, err)
			if axis == "memory" {
				l.MaxInterfaces = 4
				baseline, err = l.workspaceBytes()
				require.NoError(t, err)
				l.MaxReaderBytes = 2*baseline + 4096
			}
			ctx, err := WithOfflineReaderLimits(t.Context(), l)
			require.NoError(t, err)
			f := multidomainFixture{}
			f.section(binary.LittleEndian)
			f.intf(layers.LinkTypeRaw, 0, 0)
			f.packet(6, 0, 1, multidomainUDP(t, layers.LinkTypeRaw, 2000, "a"))
			first, err := openLimitedCursor(t, ctx, f.raw)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, first.Close()) })
			second, err := openLimitedCursor(t, ctx, f.raw)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, second.Close()) })
			before := readerBytes(ctx)
			_, err = openLimitedCursor(t, ctx, f.raw)
			require.Error(t, err)
			if axis == "memory" {
				require.ErrorContains(t, err, "buffering limit")
			} else {
				require.ErrorContains(t, err, "interface limit")
			}
			require.Equal(t, before, readerBytes(ctx), "failed constructor must not retire sibling reservations")
			_, err = second.Next(ctx)
			require.NoError(t, err)
			require.NoError(t, first.Close())
			third, err := openLimitedCursor(t, ctx, f.raw)
			require.NoError(t, err)
			require.NoError(t, third.Close())
			require.NoError(t, second.Close())
			require.Zero(t, readerBytes(ctx))
			require.Zero(t, offlineInterfaceBudgetFromContext(ctx).used)
		})
	}
}

func readerStatBlock(f *multidomainFixture, comment string) {
	body := make([]byte, 12+4+(len(comment)+3)&^3+4)
	f.order.PutUint16(body[12:], 1)
	f.order.PutUint16(body[14:], uint16(len(comment)))
	copy(body[16:], comment)
	f.block(5, body)
}
func TestOfflineReaderMetadataReplacementAndSectionsDoNotAccumulate(t *testing.T) {
	l := smallReaderLimits()
	l.MaxInterfaces = 1
	baseline, err := l.workspaceBytes()
	require.NoError(t, err)
	l.MaxReaderBytes = baseline + 8192
	ctx, err := WithOfflineReaderLimits(t.Context(), l)
	require.NoError(t, err)
	f := multidomainFixture{}
	for section := range 12 {
		order := binary.ByteOrder(binary.LittleEndian)
		if section%2 != 0 {
			order = binary.BigEndian
		}
		f.section(order)
		f.intf(layers.LinkTypeRaw, 0, 0)
		for range 20 {
			readerStatBlock(&f, "retained option metadata")
			f.packet(6, 0, 1, multidomainUDP(t, layers.LinkTypeRaw, 2000, "a"))
		}
	}
	c, err := openLimitedCursor(t, ctx, f.raw)
	require.NoError(t, err)
	count := 0
	for {
		_, err = c.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		count++
		require.LessOrEqual(t, readerBytes(ctx), l.MaxReaderBytes)
	}
	require.Equal(t, 240, count)
	require.NoError(t, c.Close())
	require.Zero(t, readerBytes(ctx))
	require.Zero(t, offlineInterfaceBudgetFromContext(ctx).used)
}

func TestOfflineReaderRecordAndArgumentLimitsOnActualRunner(t *testing.T) {
	l := smallReaderLimits()
	l.MaxFiles = 65
	frame := multidomainUDP(t, layers.LinkTypeRaw, 2000, "ordered")
	path := multidomainPath(t, provenanceCapture(t, layers.LinkTypeRaw, [][]byte{frame}, false, false))
	paths := make([]string, 65)
	for i := range paths {
		paths[i] = path
	}
	count := 0
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{OfflineReaderLimits: &l}, func(_ context.Context, packets <-chan PacketInfo) error {
		for p := range packets {
			count++
			p.ReleaseForwardingPayload()
		}
		return nil
	}))
	require.Equal(t, 65, count)
	require.Error(t, RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{}, func(context.Context, <-chan PacketInfo) error { return nil }), "legacy merge/file constraint remains unchanged")
	l.MaxFiles = 64
	require.ErrorContains(t, RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{OfflineReaderLimits: &l}, func(context.Context, <-chan PacketInfo) error { return nil }), "at most 64")
	f := multidomainFixture{}
	f.section(binary.LittleEndian)
	f.intf(layers.LinkTypeRaw, 0, 0)
	f.packet(6, 0, 1, frame)
	f.block(0x00000bad, make([]byte, 512))
	count = 0
	err := RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{OfflineReaderLimits: &l}, func(_ context.Context, packets <-chan PacketInfo) error {
		for p := range packets {
			count++
			p.ReleaseForwardingPayload()
		}
		return nil
	})
	require.ErrorContains(t, err, "block length")
	require.Equal(t, 1, count, "record refusal drains accepted prefix")
}

func TestOfflineReaderStorageUsesExistingLedgerAndRejectsBroaderTempCap(t *testing.T) {
	l := smallReaderLimits()
	l.MaxTempBytes = 1 << 20
	ctx, err := WithOfflineReaderLimits(t.Context(), l)
	require.NoError(t, err)
	storage, err := offline.NewStorage(offline.ResourceLimits{Directory: t.TempDir(), DiskBytes: 2 << 20, CacheBytes: 2 << 20, MaxRecordBytes: 512, MaxSources: 1})
	require.NoError(t, err)
	_, err = withOfflineReaderStorage(ctx, storage)
	require.ErrorContains(t, err, "max_temp_bytes")
	require.Zero(t, storage.Resources().DiskBytes)
	require.NoError(t, storage.Close())
	storage, err = offline.NewStorage(offline.ResourceLimits{Directory: t.TempDir(), DiskBytes: 1 << 20, CacheBytes: 2 << 20, MaxRecordBytes: 512, MaxSources: 1})
	require.NoError(t, err)
	ctx, err = withOfflineReaderStorage(ctx, storage)
	require.NoError(t, err)
	raw := provenanceCapture(t, layers.LinkTypeRaw, [][]byte{multidomainUDP(t, layers.LinkTypeRaw, 2000, "a")}, false, false)
	c, err := openLimitedCursor(t, ctx, raw)
	require.NoError(t, err)
	require.Equal(t, readerBytes(ctx), storage.Resources().InFlightBytes)
	require.NoError(t, c.Close())
	require.Zero(t, readerBytes(ctx))
	require.Zero(t, storage.Resources().InFlightBytes)
	require.NoError(t, storage.Close())
}

type retryReaderCloser struct {
	file   io.Closer
	failed bool
}

func (c *retryReaderCloser) Close() error {
	if !c.failed {
		c.failed = true
		return errors.New("injected reader close failure")
	}
	return c.file.Close()
}
func TestOfflineReaderCleanupFailureKeepsReservationUntilRetry(t *testing.T) {
	l := smallReaderLimits()
	ctx, err := WithOfflineReaderLimits(t.Context(), l)
	require.NoError(t, err)
	raw := provenanceCapture(t, layers.LinkTypeRaw, [][]byte{multidomainUDP(t, layers.LinkTypeRaw, 2000, "a")}, false, false)
	c, err := openLimitedCursor(t, ctx, raw)
	require.NoError(t, err)
	c.closer = &retryReaderCloser{file: c.closer}
	require.ErrorContains(t, c.Close(), "injected reader close")
	require.Positive(t, readerBytes(ctx))
	require.NoError(t, c.Close())
	require.Zero(t, readerBytes(ctx))
}

func TestOfflineReaderStreamingGZIPCreatesNoTemporaryFiles(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("TMPDIR", parent)
	l := smallReaderLimits()
	l.MaxTempBytes = 1
	raw := provenanceCapture(t, layers.LinkTypeRaw, [][]byte{multidomainUDP(t, layers.LinkTypeRaw, 2000, "a")}, true, true)
	path := filepath.Join(t.TempDir(), "capture.gz")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{OfflineReaderLimits: &l}, func(_ context.Context, packets <-chan PacketInfo) error {
		for p := range packets {
			p.ReleaseForwardingPayload()
		}
		return nil
	}))
	files, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Empty(t, files)
}

func TestOfflineReaderOptionMetadataRefusalPreservesAcceptedPrefix(t *testing.T) {
	l := smallReaderLimits()
	baseline, err := l.workspaceBytes()
	require.NoError(t, err)
	l.MaxReaderBytes = baseline + 600
	ctx, err := WithOfflineReaderLimits(t.Context(), l)
	require.NoError(t, err)
	f := multidomainFixture{}
	f.section(binary.LittleEndian)
	f.intf(layers.LinkTypeRaw, 0, 0)
	f.packet(6, 0, 1, multidomainUDP(t, layers.LinkTypeRaw, 2000, "prefix"))
	body := make([]byte, 408)
	f.order.PutUint16(body, uint16(layers.LinkTypeRaw))
	f.order.PutUint32(body[4:], 65535)
	f.order.PutUint16(body[8:], 2)
	f.order.PutUint16(body[10:], 388)
	copy(body[12:], bytes.Repeat([]byte{'n'}, 388))
	f.block(1, body)
	c, err := openLimitedCursor(t, ctx, f.raw)
	require.NoError(t, err)
	_, err = c.Next(ctx)
	require.NoError(t, err)
	_, err = c.Next(ctx)
	require.ErrorContains(t, err, "buffering limit")
	require.LessOrEqual(t, readerBytes(ctx), l.MaxReaderBytes)
	require.NoError(t, c.Close())
	require.Zero(t, readerBytes(ctx))
	require.Zero(t, offlineInterfaceBudgetFromContext(ctx).used)
}
