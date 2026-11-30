package pcap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func testFragmentGroup(t *testing.T, knownLast bool) *packetview.FragmentOriginals {
	t.Helper()
	group, err := packetview.NewFragmentOriginals([]packetview.FragmentRecord{
		{Data: []byte{2}, LinkType: layers.LinkTypeEthernet, Capture: gopacket.CaptureInfo{Timestamp: time.Unix(8, 765), CaptureLength: 1, Length: 7}, PhysicalOrdinal: 5, TimestampKnown: true},
		{Data: []byte{3}, LinkType: layers.LinkTypeEthernet, Capture: gopacket.CaptureInfo{Timestamp: time.Unix(5, 432), CaptureLength: 1, Length: 9}, PhysicalOrdinal: 7, TimestampKnown: knownLast},
	})
	require.NoError(t, err)
	return group
}

func TestFragmentBatchWritesPhysicalRecordsBetweenOrdinaryPackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "physical.pcap")
	w, err := NewWriter(path)
	require.NoError(t, err)
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	legacy := func(b byte) *data.CapturedPacket {
		return &data.CapturedPacket{Data: []byte{b}, LinkType: 1, CaptureLength: 1, OriginalLength: 1, TimestampNs: time.Unix(4, 321).UnixNano()}
	}
	packets := []*data.CapturedPacket{legacy(1), legacy(99), legacy(4)}
	require.ErrorContains(t, w.WriteFragmentBatch(t.Context(), packets, []*packetview.FragmentOriginals{nil, testFragmentGroup(t, false), nil}), "no physical timestamp")
	require.NoError(t, w.WriteFragmentBatch(t.Context(), packets, []*packetview.FragmentOriginals{nil, testFragmentGroup(t, true), nil}))
	w.Stop()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for i, length := range []int{1, 7, 9, 1} {
		raw, ci, err := r.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i + 1)}, raw)
		require.Equal(t, 1, ci.CaptureLength)
		require.Equal(t, length, ci.Length)
		want := []time.Time{time.Unix(4, 321), time.Unix(8, 765), time.Unix(5, 432), time.Unix(4, 321)}
		require.True(t, ci.Timestamp.Equal(want[i]))
	}
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
	require.ErrorContains(t, w.WriteFragmentBatch(t.Context(), packets, []*packetview.FragmentOriginals{nil, testFragmentGroup(t, true), nil}), "not active")
}

func TestFragmentBatchWaitsForWriteEvenWhenCanceledAfterAdmission(t *testing.T) {
	w := &Writer{started: true, writeQueue: make(chan writeRequest, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	group := testFragmentGroup(t, true)
	packets, groups := []*data.CapturedPacket{nil}, []*packetview.FragmentOriginals{group}
	done := make(chan error, 1)
	go func() { done <- w.WriteFragmentBatch(ctx, packets, groups) }()
	request := <-w.writeQueue
	cancel()
	select {
	case <-done:
		t.Fatal("borrowed physical storage was released before the worker finished")
	default:
	}
	diskErr := errors.New("output failed")
	request.written <- diskErr
	require.ErrorIs(t, <-done, diskErr)
	require.ErrorIs(t, w.WriteFragmentBatch(ctx, packets, groups), context.Canceled)
	require.Empty(t, w.writeQueue)
}

func TestFragmentBatchReturnsActualWorkerWriteFailure(t *testing.T) {
	w, err := NewWriter(filepath.Join(t.TempDir(), "closed.pcap"))
	require.NoError(t, err)
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	require.NoError(t, w.file.Close())
	require.ErrorIs(t, w.WriteFragmentBatch(t.Context(), []*data.CapturedPacket{nil}, []*packetview.FragmentOriginals{testFragmentGroup(t, true)}), os.ErrClosed)
	require.ErrorContains(t, w.Flush(t.Context()), "write errors")
}

// Fail once at the next record header after the first complete record, and
// accept any subsequent writes so an erroneous suffix would be observable.
type failAfterFirstFragment struct {
	bytes.Buffer
	failed bool
}

func (d *failAfterFirstFragment) Write(data []byte) (int, error) {
	const fileAndFirstRecord = 24 + 16 + 1
	if d.Len() == fileAndFirstRecord && !d.failed {
		d.failed = true
		return 0, io.ErrShortWrite
	}
	return d.Buffer.Write(data)
}

func TestAcknowledgedFragmentBatchStopsAtFirstFailedRecord(t *testing.T) {
	w, err := NewWriter(filepath.Join(t.TempDir(), "prefix.pcap"))
	require.NoError(t, err)
	disk := &failAfterFirstFragment{}
	w.writer = pcapgo.NewWriterNanos(disk)
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	later := &data.CapturedPacket{Data: []byte{4}, LinkType: 1, CaptureLength: 1, OriginalLength: 1, TimestampNs: time.Unix(1, 0).UnixNano()}
	require.ErrorContains(t, w.WriteFragmentBatch(t.Context(), []*data.CapturedPacket{nil, later}, []*packetview.FragmentOriginals{testFragmentGroup(t, true), nil}), io.ErrShortWrite.Error())
	r, err := pcapgo.NewReader(bytes.NewReader(disk.Bytes()))
	require.NoError(t, err)
	first, _, err := r.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, []byte{2}, first)
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
