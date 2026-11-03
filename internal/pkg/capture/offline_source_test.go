package capture

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineSourceRuntimeFailureBeforeCancellation(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0), time.Unix(2, 0)})
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw[:len(raw)-1], 0600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var notified error
	var callbacks int
	var originals atomic.Uint64
	var got []PacketInfo
	err = RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{
		OnOriginalRecord: func() { originals.Add(1) },
		OnRuntimeError: func(cause error) {
			callbacks++
			require.NoError(t, ctx.Err(), "fault publication precedes owner cancellation")
			notified = cause
			cancel()
		},
	}, func(_ context.Context, packets <-chan PacketInfo) error {
		for packet := range packets {
			got = append(got, packet)
		}
		return nil
	})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorIs(t, notified, io.ErrUnexpectedEOF)
	require.Equal(t, 1, callbacks)
	require.EqualValues(t, 1, originals.Load())
	require.Len(t, got, 1)
}

func TestOfflineSourceSuccessReadCountBeforeCancellation(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var records int
	var runtimeFault atomic.Bool
	err := RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{
		OnOriginalRecord: func() { records++; cancel() }, OnRuntimeError: func(error) { runtimeFault.Store(true) },
	}, func(_ context.Context, packets <-chan PacketInfo) error {
		for range packets {
			t.Error("canceled record must not be handed off")
		}
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, records)
	require.False(t, runtimeFault.Load())
}

func TestOfflineSourcePreparedIdentityMustMatchExecution(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)})
	replacement := writeTimestampedTestPCAP(t, []time.Time{time.Unix(2, 0)})
	// Even equal length/modification time cannot authorize a new file object.
	oldInfo, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.Chtimes(replacement, oldInfo.ModTime(), oldInfo.ModTime()))
	var records int
	var got []PacketInfo
	var fault error
	err = RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{
		SourceNodeID: "source-test", OnCaptureActivation: func(string) error { return os.Rename(replacement, path) },
		OnOriginalRecord: func() { records++ }, OnRuntimeError: func(err error) { fault = err },
	}, func(_ context.Context, packets <-chan PacketInfo) error {
		for packet := range packets {
			got = append(got, packet)
		}
		return nil
	})
	require.ErrorIs(t, err, offline.ErrSourceChanged)
	require.ErrorIs(t, fault, offline.ErrSourceChanged)
	require.Zero(t, records)
	require.Empty(t, got)
}

type offlineEOFMutation struct {
	offlinePacketReader
	mutate func()
}

func (r offlineEOFMutation) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := r.offlinePacketReader.ReadPacketData()
	if err == io.EOF {
		r.mutate()
	}
	return data, ci, err
}

func TestOfflineCursorChangedInputAtEOFIsNotCleanEOF(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)})
	c, err := newOfflineCursor(t.Context(), pcaptypes.CreateOfflinePathInterface(path), "", 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, c.Close()) }()
	_, err = c.Next(t.Context())
	require.NoError(t, err)
	c.reader = offlineEOFMutation{offlinePacketReader: c.reader, mutate: func() {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		require.NoError(t, err)
		_, err = file.Write([]byte{0})
		require.NoError(t, err)
		require.NoError(t, file.Close())
	}}
	_, err = c.Next(t.Context())
	require.ErrorIs(t, err, offline.ErrSourceChanged)
	require.False(t, errors.Is(err, io.EOF), "legacy ordered consumers treat IsEOF as normal completion")
}

func TestOfflineSourceFilteredRecordsAdvanceGlobalClock(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	ordinary := securityFragment(0, false, "filtered")
	ordinary.Id = 456
	ordinary.Protocol = layers.IPProtocolTCP
	base := time.Unix(1700000000, 0)
	path := writeSafetyPCAP(t, []safetyRecord{{frames[0], base}, {serializeSafetyIPv4(t, ordinary), base.Add(31 * time.Second)}, {frames[1], base.Add(time.Second)}})
	var got []PacketInfo
	var records int
	err := RunOfflineSourceOrderStream(t.Context(), []string{path, path}, "ip proto 17", CaptureOptions{ReassembleIPFragments: true, OnOriginalRecord: func() { records++ }}, func(_ context.Context, packets <-chan PacketInfo) error {
		for packet := range packets {
			got = append(got, packet)
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 6, records)
	// The first file's first fragment expires on a filtered record. The second
	// file has an isolated map and the same pass highwater; no old state revives.
	require.Len(t, got, 1)
	require.Equal(t, uint32(1), got[0].SourceIndex, "only the independently reopened file completes a new datagram")
}
