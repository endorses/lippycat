package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOfflineFragmentDefaultLogging(t *testing.T) {
	const childEnv = "LIPPYCAT_OFFLINE_FRAGMENT_LOG_TEST"
	if scenario := os.Getenv(childEnv); scenario != "" {
		runOfflineFragmentLoggingScenario(t, scenario)
		return
	}
	for _, scenario := range []string{"completed", "rejected", "canceled", "fragment_free", "preflight_failure"} {
		t.Run(scenario, func(t *testing.T) {
			// The subprocess owns the actual logger singleton/stderr. Other capture
			// tests may disable it, so mutating the parent singleton is unsafe.
			cmd := exec.Command(os.Args[0], "-test.run=^TestOfflineFragmentDefaultLogging$", "-test.timeout=30s")
			cmd.Env = append(os.Environ(), childEnv+"="+scenario, "LOG_LEVEL=INFO")
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			var summaries []OfflineFragmentDiagnostics
			scanner := bufio.NewScanner(bytes.NewReader(output))
			for scanner.Scan() {
				var record struct {
					Message string          `json:"msg"`
					IPv4    json.RawMessage `json:"ipv4"`
					IPv6    json.RawMessage `json:"ipv6"`
				}
				if json.Unmarshal(scanner.Bytes(), &record) != nil || record.Message != "Offline fragment diagnostics" {
					continue
				}
				var summary OfflineFragmentDiagnostics
				require.NoError(t, json.Unmarshal(record.IPv4, &summary.IPv4))
				require.NoError(t, json.Unmarshal(record.IPv6, &summary.IPv6))
				summaries = append(summaries, summary)
			}
			require.NoError(t, scanner.Err())
			if scenario == "fragment_free" || scenario == "preflight_failure" {
				require.Empty(t, summaries, "%s", output)
				return
			}
			require.Len(t, summaries, 1, "%s", output)
			s := summaries[0]
			require.Zero(t, s.IPv4.InFlightDatagrams)
			require.Zero(t, s.IPv4.InFlightFragments)
			require.Zero(t, s.IPv4.InFlightPayloadBytes)
			require.Zero(t, s.IPv4.ExpiredDatagrams, "retirement is not expiry")
			require.Zero(t, s.IPv6.RetainedDatagrams)
			require.Zero(t, s.IPv6.InFlightFragments)
			require.Zero(t, s.IPv6.InFlightPayloadBytes)
			switch scenario {
			case "completed":
				require.Equal(t, uint64(2), s.IPv4.ObservedFragments)
				require.Equal(t, uint64(1), s.IPv4.CompletedDatagrams)
				require.Zero(t, s.IPv4.RejectedFragments)
			case "rejected":
				require.Equal(t, uint64(2), s.IPv4.ObservedFragments)
				require.Equal(t, uint64(1), s.IPv4.RejectedFragments)
				require.Equal(t, uint64(1), s.IPv4.Rejections.OverlapConflict)
			case "canceled":
				require.Equal(t, uint64(1), s.IPv4.ObservedFragments)
				require.Zero(t, s.IPv4.CompletedDatagrams)
				require.Zero(t, s.IPv4.RejectedFragments)
			}
		})
	}
}

func runOfflineFragmentLoggingScenario(t *testing.T, scenario string) {
	t.Helper()
	at := time.Unix(1700000000, 0)
	fragment := func(offset uint16, more bool, payload string) safetyRecord {
		return safetyRecord{serializeSafetyIPv4(t, securityFragment(offset, more, payload)), at}
	}
	records := []safetyRecord{fragment(0, true, "ABCDEFGH"), fragment(8, false, "IJKLMNOP")}
	switch scenario {
	case "rejected":
		records[1] = fragment(0, true, "XBCDEFGH")
	case "fragment_free", "preflight_failure":
		records = []safetyRecord{fragment(0, false, "ABCDEFGH")}
	case "canceled":
		whole := securityFragment(0, false, "WHOLE")
		whole.Id++
		records = []safetyRecord{records[0], {data: serializeSafetyIPv4(t, whole), time: at}}
	}
	path := writeSafetyPCAP(t, records)
	paths := []string{path}
	if scenario == "preflight_failure" {
		paths = append(paths, filepath.Join(t.TempDir(), "missing.pcap"))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := RunOfflineSourceOrderStream(ctx, paths, "", CaptureOptions{ReassembleIPFragments: true}, func(_ context.Context, input <-chan PacketInfo) error {
		for range input {
			if scenario == "canceled" {
				cancel()
				return context.Canceled
			}
		}
		return nil
	})
	if scenario == "rejected" {
		require.ErrorContains(t, err, "conflicting IPv4 fragment overlap")
	} else if scenario == "preflight_failure" {
		require.Error(t, err)
	} else if scenario == "canceled" {
		require.ErrorIs(t, err, context.Canceled)
	} else {
		require.NoError(t, err)
	}
}
