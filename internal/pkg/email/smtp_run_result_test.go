package email

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type smtpResultSource struct {
	io.Reader
	err    error
	closed atomic.Bool
}

func (r *smtpResultSource) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return r.Reader.Read(p)
}
func (r *smtpResultSource) Close() error { r.closed.Store(true); return nil }

type smtpResultHandler struct {
	source       *smtpResultSource
	failures     int
	beforeClose  bool
	observations int
}

func (h *smtpResultHandler) HandleSMTPLine(string, *types.EmailMetadata, string, gopacket.Flow) {
	h.observations++
}
func (h *smtpResultHandler) HandleSMTPFailure() {
	h.failures++
	h.beforeClose = !h.source.closed.Load()
}

func TestSMTPRunOutcomesBeforeReaderCleanup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		text     string
		err      error
		limit    int
		canceled bool
		want     smtpRunResult
	}{
		{name: "clean EOF", want: smtpRunEOF},
		{name: "partial final line", text: "MAIL FROM:<unfinished", want: smtpRunEOF},
		{name: "source failure", err: errors.New("source failed"), want: smtpRunFailed},
		{name: "transaction resource refusal", text: "MAIL FROM:<sender@example.test>\r\n", limit: 8, want: smtpRunFailed},
		{name: "cancellation", canceled: true, want: smtpRunCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			source := &smtpResultSource{Reader: strings.NewReader(tc.text), err: tc.err}
			handler := &smtpResultHandler{source: source}
			stream := createSMTPStream(source, ctx, &smtpStreamFactory{handler: handler, maxPendingBytes: tc.limit}, gopacket.Flow{}, gopacket.Flow{}, false, "outcome")
			require.Equal(t, tc.want, stream.run())
			require.True(t, source.closed.Load())
			require.Zero(t, handler.observations)
			if tc.want == smtpRunFailed {
				require.Equal(t, 1, handler.failures)
				require.True(t, handler.beforeClose, "failure must own its terminal outcome before reader teardown")
			} else {
				require.Zero(t, handler.failures)
			}
		})
	}
}
