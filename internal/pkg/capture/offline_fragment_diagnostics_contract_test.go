package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func fragmentDiagnosticsContext(ctx context.Context) context.Context {
	ctx = WithIPv4DefragConfig(ctx, IPv4DefragConfig{StaleAge: time.Hour, SweepInterval: time.Hour})
	return WithIPv6DefragConfig(ctx, IPv6DefragConfig{StaleAge: time.Hour})
}

func fragmentDiagnosticsMixedPCAP(t *testing.T) (string, OfflineFragmentDiagnostics) {
	t.Helper()
	return fragmentDiagnosticsMixedPCAPOrder(t, false)
}

func fragmentDiagnosticsMixedPCAPOrder(t *testing.T, regress bool) (string, OfflineFragmentDiagnostics) {
	t.Helper()
	v4 := udpFragmentFrames(t, false, 5060, []byte("captured mixed fragment payload with a complete UDP message"))
	v6 := udpFragmentFrames(t, true, 5060, []byte("captured mixed fragment payload with a complete UDP message"))
	atomic := append([]byte(nil), v6[0][:48]...)
	atomic[42], atomic[43] = 0, 0
	atomic = append(atomic, v6[0][48:]...)
	atomic = append(atomic, v6[1][48:]...)
	binary.BigEndian.PutUint16(atomic[4:6], uint16(len(atomic)-40))
	var records []safetyRecord
	for index, frame := range [][]byte{v4[0], v4[0], v4[1], v6[0], v6[0], v6[1], atomic, v4[0], v6[0]} {
		seconds := 100 + int64(index)
		if regress && index == 6 {
			seconds = 101
		}
		records = append(records, safetyRecord{data: frame, time: time.Unix(seconds, 123).UTC()})
	}
	return writeSafetyPCAP(t, records), OfflineFragmentDiagnostics{
		IPv4: IPv4DefragSnapshot{ObservedFragments: 4, CompletedDatagrams: 1},
		IPv6: IPv6DefragSnapshot{ObservedFragments: 5, CompletedDatagrams: 1, AtomicDatagrams: 1},
	}
}

func fragmentDiagnosticsDevices(paths []string) []pcaptypes.PcapInterface {
	devices := make([]pcaptypes.PcapInterface, len(paths))
	for index, path := range paths {
		devices[index] = pcaptypes.CreateOfflinePathInterface(path)
	}
	return devices
}

func fragmentDiagnosticsRun(t *testing.T, mode string, ctx context.Context, paths []string, filter string, consumer func(context.Context, <-chan PacketInfo) error) error {
	t.Helper()
	if mode == "sourceorder" {
		return RunOfflineSourceOrderStream(ctx, paths, filter, CaptureOptions{ReassembleIPFragments: true}, consumer)
	}
	devices := fragmentDiagnosticsDevices(paths)
	if mode == "ordered" {
		return RunOfflineOrderedStream(ctx, devices, filter, consumer)
	}
	storage := sortTestStorage(t, 8<<20)
	if mode == "sorted" {
		cleanup, err := RunOfflineSortedStream(ctx, devices, filter, storage, nil, consumer)
		if cleanup != nil {
			err = errors.Join(err, cleanup.Close())
		}
		return err
	}
	prepared, err := PrepareOfflineLocatorStream(ctx, devices, filter, storage, nil)
	if err == nil {
		err = prepared.Replay(ctx, consumer)
	}
	if prepared != nil {
		err = errors.Join(err, prepared.Close())
	}
	return err
}

func fragmentDiagnosticsCollect(dst *[]PacketInfo) func(context.Context, <-chan PacketInfo) error {
	return func(_ context.Context, input <-chan PacketInfo) error {
		for packet := range input {
			*dst = append(*dst, packet)
		}
		return nil
	}
}

func requireFragmentDiagnosticRetirement(t *testing.T, report OfflineFragmentDiagnostics) {
	t.Helper()
	require.Zero(t, report.IPv4.InFlightDatagrams)
	require.Zero(t, report.IPv4.InFlightFragments)
	require.Zero(t, report.IPv4.InFlightPayloadBytes)
	require.Zero(t, report.IPv6.RetainedDatagrams)
	require.Zero(t, report.IPv6.InFlightFragments)
	require.Zero(t, report.IPv6.InFlightPayloadBytes)
	require.Zero(t, report.IPv6.PoisonedDatagrams)
}

func TestOfflineFragmentDiagnosticsMixedPhysicalScansAndFreshPasses(t *testing.T) {
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		t.Run(mode, func(t *testing.T) {
			path, single := fragmentDiagnosticsMixedPCAP(t)
			want := single
			want.IPv4.ObservedFragments *= 2
			want.IPv4.CompletedDatagrams *= 2
			want.IPv6.ObservedFragments *= 2
			want.IPv6.CompletedDatagrams *= 2
			want.IPv6.AtomicDatagrams *= 2
			var reports []OfflineFragmentDiagnostics
			ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			var reference []PacketInfo
			for pass := range 2 {
				var packets []PacketInfo
				require.NoError(t, fragmentDiagnosticsRun(t, mode, ctx, []string{path, path}, "", fragmentDiagnosticsCollect(&packets)))
				require.Len(t, reports, pass+1, "one report for the physical scan, not one per reader or replay")
				require.Equal(t, want, reports[pass], "duplicate attempts and atomic datagrams keep their existing units; EOF is not expiry")
				requireFragmentDiagnosticRetirement(t, reports[pass])
				require.Len(t, packets, 6)
				if pass == 0 {
					reference = packets
					continue
				}
				for index, packet := range packets {
					require.Equal(t, reference[index].Packet.Data(), packet.Packet.Data())
					require.Equal(t, reference[index].LinkType, packet.LinkType)
					require.True(t, reference[index].Packet.Metadata().Timestamp.Equal(packet.Packet.Metadata().Timestamp))
				}
			}
			require.Equal(t, reports[0], reports[1], "reusing the observer context cannot accumulate an earlier pass")
		})
	}
}

func TestOfflineFragmentDiagnosticsPCAPNGSectionsCountSharedIPv6PoolOnce(t *testing.T) {
	fixture := multidomainFixture{}
	v4 := udpFragmentFrames(t, false, 5060, []byte("physical section and interface isolation controls"))
	v6 := udpFragmentFrames(t, true, 5060, []byte("physical section and interface isolation controls"))
	for section, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		fixture.section(order)
		fixture.intf(layers.LinkTypeRaw, 6, 0)
		for index, frame := range [][]byte{v4[0], v6[0], v4[1], v6[1], v4[0], v6[0]} {
			fixture.packet(6, 0, uint64(100+section*10+index)*1_000_000, frame)
		}
	}
	path := multidomainPath(t, fixture.raw)
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		t.Run(mode, func(t *testing.T) {
			var reports []OfflineFragmentDiagnostics
			ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			var packets []PacketInfo
			require.NoError(t, fragmentDiagnosticsRun(t, mode, ctx, []string{path, path}, "", fragmentDiagnosticsCollect(&packets)))
			require.Len(t, reports, 1)
			require.Equal(t, OfflineFragmentDiagnostics{
				IPv4: IPv4DefragSnapshot{ObservedFragments: 12, CompletedDatagrams: 4},
				IPv6: IPv6DefragSnapshot{ObservedFragments: 12, CompletedDatagrams: 4},
			}, reports[0], "closed section scopes must not cause repeated shared-pool totals")
			require.Len(t, packets, 8)
			requireFragmentDiagnosticRetirement(t, reports[0])
		})
	}
}

func TestOfflineFragmentDiagnosticsPrepareReportsReplayDoesNot(t *testing.T) {
	path, want := fragmentDiagnosticsMixedPCAP(t)
	var reports []OfflineFragmentDiagnostics
	ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
	prepared, err := PrepareOfflineLocatorStream(ctx, fragmentDiagnosticsDevices([]string{path}), "", sortTestStorage(t, 8<<20), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, prepared.Close()) })
	require.Equal(t, []OfflineFragmentDiagnostics{want}, reports, "physical reading is finished before prepared replay")
	var replayReports []OfflineFragmentDiagnostics
	replayContext := WithOfflineFragmentObserver(ctx, func(report OfflineFragmentDiagnostics) { replayReports = append(replayReports, report) })
	for range 2 {
		var packets []PacketInfo
		require.NoError(t, prepared.Replay(replayContext, fragmentDiagnosticsCollect(&packets)))
		require.Len(t, packets, 3)
		visited := 0
		require.NoError(t, prepared.ReplayPackets(replayContext, func(context.Context, PacketInfo) error { visited++; return nil }))
		require.Equal(t, 3, visited)
	}
	require.Empty(t, replayReports)
	require.Equal(t, []OfflineFragmentDiagnostics{want}, reports)
	copy := reports[0]
	copy.IPv6.Rejections.Malformed = 99
	require.Equal(t, want, reports[0], "the terminal snapshot contains detached values")
}

func TestOfflineFragmentDiagnosticsBPFExcludedRecordsAdvanceExpiry(t *testing.T) {
	v4 := udpFragmentFrames(t, false, 5060, []byte("excluded records advance fragment expiry"))
	v6 := udpFragmentFrames(t, true, 5060, []byte("excluded records advance fragment expiry"))
	path := writeSafetyPCAP(t, []safetyRecord{
		{v4[0], time.Unix(100, 0)}, {v6[0], time.Unix(100, 100)},
		{multidomainUDP(t, layers.LinkTypeRaw, 9999, "excluded"), time.Unix(101, 100)},
		{v4[1], time.Unix(100, 500)}, {v6[1], time.Unix(100, 600)},
	})
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		t.Run(mode, func(t *testing.T) {
			var reports []OfflineFragmentDiagnostics
			ctx := WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{StaleAge: time.Second, SweepInterval: time.Hour})
			ctx = WithIPv6DefragConfig(ctx, IPv6DefragConfig{StaleAge: time.Second})
			ctx = WithOfflineFragmentObserver(ctx, func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			var packets []PacketInfo
			require.NoError(t, fragmentDiagnosticsRun(t, mode, ctx, []string{path}, "(ip[6:2] & 0x3fff != 0) or (ip6[6] = 44)", fragmentDiagnosticsCollect(&packets)))
			require.Empty(t, packets, "backward tails cannot revive the first fragments expired by the excluded record")
			require.Equal(t, []OfflineFragmentDiagnostics{{
				IPv4: IPv4DefragSnapshot{ObservedFragments: 2, ExpiredDatagrams: 1},
				IPv6: IPv6DefragSnapshot{ObservedFragments: 2, ExpiredDatagrams: 1},
			}}, reports)
		})
	}
}

func TestOfflineFragmentDiagnosticsNoReadinessOrPreflightReports(t *testing.T) {
	path, _ := fragmentDiagnosticsMixedPCAP(t)
	var contextReports, optionReports []OfflineFragmentDiagnostics
	ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { contextReports = append(contextReports, report) })
	options := CaptureOptions{ReassembleIPFragments: true, OnOfflineFragmentDiagnostics: func(report OfflineFragmentDiagnostics) { optionReports = append(optionReports, report) }}
	require.NoError(t, ValidateOfflineSourceFilters(ctx, []string{path}, "ip or ip6", options))
	require.Empty(t, contextReports)
	require.Empty(t, optionReports)
	options.SourceNodeID = "reader"
	sentinel := errors.New("activation denied before reading")
	options.OnCaptureActivation = func(string) error { return sentinel }
	require.ErrorIs(t, RunOfflineSourceOrderStream(ctx, []string{path}, "", options, func(context.Context, <-chan PacketInfo) error {
		t.Error("consumer activated before readiness")
		return nil
	}), sentinel)
	require.Empty(t, contextReports)
	require.Empty(t, optionReports)
	options.OnCaptureActivation = nil
	var packets []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(ctx, []string{path}, "", options, fragmentDiagnosticsCollect(&packets)))
	require.Len(t, contextReports, 1)
	require.Equal(t, contextReports, optionReports, "context and explicit options observers each get exactly one summary")
}

func TestOfflineFragmentDiagnosticsActivatedEmptyScans(t *testing.T) {
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		for _, empty := range []bool{true, false} {
			t.Run(mode+map[bool]string{true: "/empty", false: "/fully_filtered"}[empty], func(t *testing.T) {
				var records []safetyRecord
				if !empty {
					records = []safetyRecord{{multidomainUDP(t, layers.LinkTypeRaw, 9999, "excluded"), time.Unix(100, 0)}}
				}
				path := writeSafetyPCAP(t, records)
				var reports []OfflineFragmentDiagnostics
				ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
				var packets []PacketInfo
				require.NoError(t, fragmentDiagnosticsRun(t, mode, ctx, []string{path}, "tcp", fragmentDiagnosticsCollect(&packets)))
				require.Empty(t, packets)
				require.Equal(t, []OfflineFragmentDiagnostics{{}}, reports, "an activated zero-fragment scan remains observable")
			})
		}
	}
}

func TestOfflineFragmentDiagnosticsLaterHeaderFailureKeepsActualReadWork(t *testing.T) {
	good, full := fragmentDiagnosticsMixedPCAP(t)
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	require.NoError(t, os.WriteFile(bad, []byte("not a capture header"), 0600))
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		t.Run(mode, func(t *testing.T) {
			var reports []OfflineFragmentDiagnostics
			ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			var packets []PacketInfo
			require.Error(t, fragmentDiagnosticsRun(t, mode, ctx, []string{good, bad}, "", fragmentDiagnosticsCollect(&packets)))
			if mode == "sourceorder" {
				require.Empty(t, reports, "all-header readiness failed before activating a physical scan")
				return
			}
			want := full
			if mode == "ordered" {
				want = OfflineFragmentDiagnostics{IPv4: IPv4DefragSnapshot{ObservedFragments: 3, CompletedDatagrams: 1}}
			}
			require.Equal(t, []OfflineFragmentDiagnostics{want}, reports, "later setup failure cannot erase an earlier physical read")
			requireFragmentDiagnosticRetirement(t, reports[0])
		})
	}
}

func TestOfflineFragmentDiagnosticsReadFailureAndCancellationRetire(t *testing.T) {
	for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
		t.Run(mode+"/read_failure", func(t *testing.T) {
			path, want := fragmentDiagnosticsMixedPCAP(t)
			file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
			require.NoError(t, err)
			_, err = file.Write([]byte{1, 2, 3})
			require.NoError(t, err)
			require.NoError(t, file.Close())
			var reports []OfflineFragmentDiagnostics
			ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			var packets []PacketInfo
			require.ErrorIs(t, fragmentDiagnosticsRun(t, mode, ctx, []string{path}, "", fragmentDiagnosticsCollect(&packets)), io.ErrUnexpectedEOF)
			require.Equal(t, []OfflineFragmentDiagnostics{want}, reports, "record framing failure is not a native fragment rejection")
			requireFragmentDiagnosticRetirement(t, reports[0])
		})
	}
	t.Run("sourceorder/cancel", func(t *testing.T) {
		path, _ := fragmentDiagnosticsMixedPCAP(t)
		var reports []OfflineFragmentDiagnostics
		ctx, cancel := context.WithCancel(fragmentDiagnosticsContext(t.Context()))
		defer cancel()
		ctx = WithOfflineFragmentObserver(ctx, func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
		records := 0
		err := RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{ReassembleIPFragments: true, OnOriginalRecord: func() {
			records++
			if records == 2 {
				cancel()
			}
		}}, func(_ context.Context, input <-chan PacketInfo) error {
			for range input {
				t.Error("no complete message was admitted before cancellation")
			}
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 2, records)
		require.Equal(t, []OfflineFragmentDiagnostics{{IPv4: IPv4DefragSnapshot{ObservedFragments: 1}}}, reports, "the canceled second record never reached native fragment validation")
		requireFragmentDiagnosticRetirement(t, reports[0])
	})
	t.Run("ordered/cancel", func(t *testing.T) {
		path, _ := fragmentDiagnosticsMixedPCAP(t)
		var reports []OfflineFragmentDiagnostics
		ctx, cancel := context.WithCancel(fragmentDiagnosticsContext(t.Context()))
		defer cancel()
		ctx = WithOfflineFragmentObserver(ctx, func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
		outputs := 0
		err := RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices([]string{path}), "", func(_ context.Context, input <-chan PacketInfo) error {
			for range input {
				outputs++
				cancel()
				return context.Canceled
			}
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, outputs)
		require.Len(t, reports, 1)
		require.Equal(t, IPv4DefragSnapshot{ObservedFragments: 3, CompletedDatagrams: 1}, reports[0].IPv4)
		// The unbuffered handoff allows the producer to start its next read
		// before cancellation runs. It cannot advance beyond the next logical
		// packet because the consumer accepts only the first completed packet.
		v6 := reports[0].IPv6
		require.LessOrEqual(t, v6.ObservedFragments, uint64(3))
		wantV6 := IPv6DefragSnapshot{ObservedFragments: v6.ObservedFragments}
		if v6.ObservedFragments == 3 {
			wantV6.CompletedDatagrams = 1
		}
		require.Equal(t, wantV6, v6, "cancellation retires actual partial reads without expiry or rejection")
		requireFragmentDiagnosticRetirement(t, reports[0])
	})
	for _, mode := range []string{"sorted", "locator"} {
		t.Run(mode+"/cancel", func(t *testing.T) {
			path, want := fragmentDiagnosticsMixedPCAPOrder(t, true)
			var reports []OfflineFragmentDiagnostics
			ctx, cancel := context.WithCancel(fragmentDiagnosticsContext(t.Context()))
			defer cancel()
			ctx = WithOfflineFragmentObserver(ctx, func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
			canceledAfterRead := false
			progress := func(state OfflineSortProgress) {
				// Sorting is a forced notification after the physical scan. Unlike
				// periodic Reading updates, this boundary needs no wall-clock wait.
				if state.Phase == "Sorting" {
					require.Equal(t, uint64(3), state.LogicalPackets)
					canceledAfterRead = true
					cancel()
				}
			}
			storage := sortTestStorage(t, 8<<20)
			var err error
			if mode == "sorted" {
				cleanup, runErr := RunOfflineSortedStream(ctx, fragmentDiagnosticsDevices([]string{path}), "", storage, progress, func(replayCtx context.Context, input <-chan PacketInfo) error {
					for range input {
						t.Error("canceled preprocessing must not deliver a replay packet")
					}
					return replayCtx.Err()
				})
				err = runErr
				if cleanup != nil {
					err = errors.Join(err, cleanup.Close())
				}
			} else {
				prepared, runErr := PrepareOfflineLocatorStream(ctx, fragmentDiagnosticsDevices([]string{path}), "", storage, progress)
				err = runErr
				if prepared != nil {
					err = errors.Join(err, prepared.Close())
				}
			}
			require.True(t, canceledAfterRead)
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, []OfflineFragmentDiagnostics{want}, reports)
			requireFragmentDiagnosticRetirement(t, reports[0])
		})
	}
}

func TestOfflineFragmentDiagnosticsPrimaryRejectionAfterMixedRead(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, mode := range []string{"sourceorder", "ordered", "sorted", "locator"} {
			name := mode + map[bool]string{false: "/ipv4", true: "/ipv6"}[ipv6]
			t.Run(name, func(t *testing.T) {
				v4 := udpFragmentFrames(t, false, 5060, []byte("mixed complete messages before one conflict"))
				v6 := udpFragmentFrames(t, true, 5060, []byte("mixed complete messages before one conflict"))
				bad := append([]byte(nil), v4[0]...)
				if ipv6 {
					bad = append([]byte(nil), v6[0]...)
				}
				bad[len(bad)-1] ^= 1
				var records []safetyRecord
				for index, frame := range [][]byte{v4[0], v4[1], v6[0], v6[1], v4[0], v6[0], bad} {
					records = append(records, safetyRecord{frame, time.Unix(100+int64(index), 0)})
				}
				path := writeSafetyPCAP(t, records)
				var reports []OfflineFragmentDiagnostics
				ctx := WithOfflineFragmentObserver(fragmentDiagnosticsContext(t.Context()), func(report OfflineFragmentDiagnostics) { reports = append(reports, report) })
				var packets []PacketInfo
				err := fragmentDiagnosticsRun(t, mode, ctx, []string{path}, "", fragmentDiagnosticsCollect(&packets))
				if ipv6 {
					require.ErrorContains(t, err, "overlapping IPv6 fragments")
				} else {
					require.ErrorContains(t, err, "conflicting IPv4 fragment overlap")
				}
				require.Len(t, reports, 1)
				want := OfflineFragmentDiagnostics{IPv4: IPv4DefragSnapshot{ObservedFragments: 3, CompletedDatagrams: 1}, IPv6: IPv6DefragSnapshot{ObservedFragments: 3, CompletedDatagrams: 1}}
				if ipv6 {
					want.IPv6.ObservedFragments++
					want.IPv6.RejectedFragments = 1
					want.IPv6.Rejections.OverlapConflict = 1
				} else {
					want.IPv4.ObservedFragments++
					want.IPv4.RejectedFragments = 1
					want.IPv4.Rejections.OverlapConflict = 1
				}
				require.Equal(t, want, reports[0], "a rejected attempt has exactly one primary reason in the final mixed-family summary")
				requireFragmentDiagnosticRetirement(t, reports[0])
			})
		}
	}
}
