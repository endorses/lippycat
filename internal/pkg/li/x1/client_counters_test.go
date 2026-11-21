//go:build li

package x1

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func newCounterTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(ClientConfig{
		ADMFEndpoint: "https://admf.example.test", NEIdentifier: "ne",
		KeepaliveInterval: -1, InitialBackoff: time.Nanosecond,
		MaxBackoff: time.Nanosecond, MaxRetries: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		if !c.stopped.Load() {
			c.Stop()
		}
	})
	return c
}

func counterAcknowledgment(t *testing.T, r *http.Request) *http.Response {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(reportAcknowledgment(t, body, ""))), Header: make(http.Header)}
}

func TestClientCountersActualOutcomeBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		counter func(*ClientStats) *uint64
		call    func(*Client) error
		failed  bool
	}{
		{"keepalive-sent", func(s *ClientStats) *uint64 { return &s.KeepalivesSent }, recordCounterKeepalive, false},
		{"keepalive-failed", func(s *ClientStats) *uint64 { return &s.KeepalivesFailed }, recordCounterKeepalive, true},
		{"task-sent", func(s *ClientStats) *uint64 { return &s.TaskReportsSent }, func(c *Client) error { return c.ReportTaskWarning(context.Background(), uuid.New(), "warning") }, false},
		{"task-failed", func(s *ClientStats) *uint64 { return &s.TaskReportsFailed }, func(c *Client) error { return c.ReportTaskWarning(context.Background(), uuid.New(), "warning") }, true},
		{"destination-sent", func(s *ClientStats) *uint64 { return &s.DestinationReportsSent }, func(c *Client) error { return c.ReportDeliveryRecovered(context.Background(), uuid.New()) }, false},
		{"destination-failed", func(s *ClientStats) *uint64 { return &s.DestinationReportsFailed }, func(c *Client) error { return c.ReportDeliveryRecovered(context.Background(), uuid.New()) }, true},
		{"ne-sent", func(s *ClientStats) *uint64 { return &s.NEReportsSent }, func(c *Client) error { return c.ReportStartup(context.Background()) }, false},
		{"ne-failed", func(s *ClientStats) *uint64 { return &s.NEReportsFailed }, func(c *Client) error { return c.ReportStartup(context.Background()) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCounterTestClient(t)
			epoch := c.Stats().CounterEpoch
			require.NotEmpty(t, epoch)
			require.False(t, c.Stats().CountersSaturated)
			var requests int
			c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				if tt.failed {
					return startupResponse(http.StatusServiceUnavailable), nil
				}
				return counterAcknowledgment(t, r), nil
			})
			c.mu.Lock()
			*tt.counter(&c.stats) = math.MaxUint64 - 1
			c.stats.addCounter(tt.counter(&c.stats), 0)
			c.mu.Unlock()
			for n := 0; n < 2; n++ {
				err := tt.call(c)
				if tt.failed {
					require.ErrorIs(t, err, ErrRequestFailed)
				} else {
					require.NoError(t, err)
				}
				s := c.Stats()
				require.Equal(t, uint64(math.MaxUint64), *tt.counter(&s))
				require.Equal(t, n == 1, s.CountersSaturated)
				require.Equal(t, epoch, s.CounterEpoch)
				c.mu.Lock()
				c.stats.addCounter(tt.counter(&c.stats), 0)
				c.mu.Unlock()
				require.Equal(t, s, c.Stats(), "zero increment must preserve count and marker")
			}
			if tt.failed {
				require.Equal(t, 4, requests, "each failed retry cycle records one outcome")
				require.NotEmpty(t, c.Stats().LastError)
			} else {
				require.Equal(t, 2, requests)
			}
		})
	}
}

// Match the existing loop boundary: direct SendKeepalive itself is uncounted.
func recordCounterKeepalive(c *Client) error {
	err := c.SendKeepalive(context.Background())
	c.recordKeepaliveResult(err)
	return err
}

func TestClientCountersCappedTotalsPreserveRetryAcknowledgmentAndHealth(t *testing.T) {
	c := newCounterTestClient(t)
	c.config.KeepaliveInterval = time.Hour
	c.mu.Lock()
	c.stats.NEReportsSent = math.MaxUint64
	c.stats.TaskReportsFailed = math.MaxUint64
	c.stats.KeepalivesSent = math.MaxUint64
	c.mu.Unlock()
	requests := 0
	c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		if requests == 1 {
			return startupResponse(http.StatusServiceUnavailable), nil
		}
		return counterAcknowledgment(t, r), nil
	})
	require.NoError(t, c.ReportStartup(context.Background()))
	require.Equal(t, 2, requests)
	require.Zero(t, c.Stats().NEReportsFailed, "a failed transport attempt is not a failed final cycle")
	require.True(t, c.Stats().CountersSaturated)
	require.NoError(t, c.SendKeepalive(context.Background()))
	require.True(t, c.Stats().LastKeepalive.IsZero())
	require.False(t, c.IsConnected(), "direct send must not fabricate the loop health observation")
	require.False(t, c.recordKeepaliveResult(nil))
	require.True(t, c.IsConnected(), "capped count must not prevent successful health refresh")
	before := c.Stats()
	require.True(t, c.recordKeepaliveResult(ErrClientStopped))
	require.Equal(t, before, c.Stats(), "normal keepalive shutdown is not a failure")
	c.mu.Lock()
	c.stats.LastKeepalive = time.Now().Add(-3 * c.config.KeepaliveInterval)
	c.mu.Unlock()
	require.False(t, c.IsConnected(), "health expires independently of diagnostic saturation")

	// Invalid acknowledgments still refuse the operation without retrying or
	// converting an HTTP 200 into a successful report after counters have capped.
	requests = 0
	c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		resp := counterAcknowledgment(t, r)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		body = bytes.ReplaceAll(body, []byte("ReportTaskIssueResponse"), []byte("KeepaliveResponse"))
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	})
	require.ErrorIs(t, c.ReportTaskWarning(context.Background(), uuid.New(), "warning"), ErrInvalidAcknowledgment)
	require.Equal(t, 1, requests)
	require.Zero(t, c.Stats().TaskReportsSent)
	require.Equal(t, uint64(math.MaxUint64), c.Stats().TaskReportsFailed)
}

func TestClientCountersLifetimePassiveAndStopLog(t *testing.T) {
	var absent *Client
	require.Equal(t, ClientStats{}, absent.Stats())
	require.Equal(t, ClientStats{}, (&Client{}).Stats())
	failed, err := NewClient(ClientConfig{})
	require.Error(t, err)
	require.Nil(t, failed)
	failed, err = NewClient(ClientConfig{ADMFEndpoint: "https://admf.example.test", TLSCAFile: "missing-counter-test-ca.pem"})
	require.Error(t, err)
	require.Nil(t, failed)
	c := newCounterTestClient(t)
	fresh := newCounterTestClient(t)
	before := c.Stats()
	require.NotEmpty(t, before.CounterEpoch)
	require.NotEqual(t, before.CounterEpoch, fresh.Stats().CounterEpoch)
	c.Start() // Negative keepalive interval leaves no background worker.
	c.SetADMFIdentifier("learned-admf")
	c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
		return counterAcknowledgment(t, r), nil
	})
	require.NoError(t, c.ReportStartup(context.Background()))
	// Replacing an HTTP transport does not replace the Client diagnostic owner.
	c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
		return counterAcknowledgment(t, r), nil
	})
	require.NoError(t, c.ReportShutdown(context.Background()))
	snapshot := c.Stats()
	require.Equal(t, before.CounterEpoch, snapshot.CounterEpoch)
	require.Equal(t, uint64(2), snapshot.NEReportsSent)
	snapshot.NEReportsSent = 99
	snapshot.CounterEpoch = "detached"
	require.Equal(t, uint64(2), c.Stats().NEReportsSent)

	var logs bytes.Buffer
	logger.UseFile(&logs)
	defer logger.UseStderr()
	c.Stop()
	var entry struct {
		Message         string `json:"msg"`
		Version         uint32 `json:"counter_version"`
		Epoch           string `json:"counter_epoch"`
		Saturated       bool   `json:"counters_saturated"`
		KeepalivesSent  uint64 `json:"keepalives_sent"`
		TaskReportsSent uint64 `json:"task_reports_sent"`
	}
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &entry))
	require.Equal(t, "X1 client stopped", entry.Message)
	require.EqualValues(t, 1, entry.Version)
	require.Equal(t, before.CounterEpoch, entry.Epoch)
	require.False(t, entry.Saturated)
	require.Equal(t, before.CounterEpoch, c.Stats().CounterEpoch)
	stopped := c.Stats()
	require.ErrorIs(t, c.ReportStartup(context.Background()), ErrClientStopped)
	require.Equal(t, stopped, c.Stats())
	require.Zero(t, fresh.Stats().NEReportsSent)
}

func TestClientCountersConcurrentActualReportsAndSnapshots(t *testing.T) {
	c := newCounterTestClient(t)
	epoch := c.Stats().CounterEpoch
	c.mu.Lock()
	c.stats.NEReportsSent = math.MaxUint64
	c.mu.Unlock()
	var requests atomic.Uint64
	c.httpClient.Transport = startupTransportFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		return counterAcknowledgment(t, r), nil
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 20 {
				require.NoError(t, c.ReportStartup(context.Background()))
				s := c.Stats()
				if s.NEReportsSent != math.MaxUint64 || !s.CountersSaturated || s.CounterEpoch != epoch || s.NEReportsFailed != 0 {
					t.Error("incoherent capped client snapshot")
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, uint64(80), requests.Load())
	require.True(t, c.Stats().LastKeepalive.IsZero())
}
