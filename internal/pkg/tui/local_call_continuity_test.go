//go:build tui || all

package tui

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func TestOfflineTCPCallDisplayUsesReplayObservationTime(t *testing.T) {
	aggregator := newOfflineLocalCallAggregator(nil, nil, 0)
	aggregator.silent = true
	defer aggregator.Stop()
	aggregator.aggregator.SetCancellationGrace(time.Second)
	aggregator.aggregator.SetBYETimewait(time.Second)
	handler := NewTUISIPHandler(nil, aggregator)
	handler.markFlow = func(string) {}
	defer handler.Close()

	at := time.Unix(100, 0)
	send := func(method, cseqMethod string, status int, cseq uint64, branch, toTag string, state voip.CallState) {
		t.Helper()
		handler.consumeSIPResult(pipeline.SIPResult{
			CallID: "synthetic-tcp", Method: method, CSeqMethod: cseqMethod, ResponseCode: status,
			CSeqNumber: cseq, ViaBranch: branch, FromTag: "synthetic-origin", ToTag: toTag, Timestamp: at,
		})
		calls := aggregator.GetCalls()
		require.Len(t, calls, 1)
		require.Equal(t, state, calls[0].State)
	}
	send("INVITE", "INVITE", 0, 1, "initial", "", voip.CallStateTrying)
	send("CANCEL", "CANCEL", 0, 1, "initial", "", voip.CallStateTrying)
	send("RESPONSE", "CANCEL", 200, 1, "initial", "first-peer", voip.CallStateTrying)
	send("RESPONSE", "INVITE", 487, 1, "initial", "first-peer", voip.CallStateCancelled)
	at = at.Add(time.Second - time.Nanosecond)
	send("INVITE", "INVITE", 0, 2, "next", "", voip.CallStateTrying)
	send("RESPONSE", "INVITE", 200, 2, "next", "second-peer", voip.CallStateActive)
	send("BYE", "BYE", 0, 3, "hangup", "second-peer", voip.CallStateEnding)
	aggregator.observeReplay(at.Add(time.Second - time.Nanosecond))
	require.Equal(t, voip.CallStateEnding, aggregator.GetCalls()[0].State)
	aggregator.observeReplay(at.Add(time.Second))
	require.Equal(t, voip.CallStateEnded, aggregator.GetCalls()[0].State)
}

func TestOfflineIndexerPublishesSettledContinuation(t *testing.T) {
	at := time.Unix(100, 0)
	sequence := uint32(100)
	var packets []*pipeline.PacketEnvelope
	send := func(delay time.Duration, start, cseqMethod string, cseq int, branch, toTag string) {
		t.Helper()
		to := "<sip:peer@example.invalid>"
		if toTag != "" {
			to += ";tag=" + toTag
		}
		message := []byte(fmt.Sprintf("%s\r\nVia: SIP/2.0/TCP example.invalid;branch=z9hG4bK-%s\r\nFrom: <sip:origin@example.invalid>;tag=origin\r\nTo: %s\r\nCall-ID: synthetic-indexed-call\r\nCSeq: %d %s\r\nContent-Length: 0\r\n\r\n", start, branch, to, cseq, cseqMethod))
		packets = append(packets, offlineSIPPacket(t, sequence, message, at.Add(delay)))
		sequence += uint32(len(message))
	}
	send(0, "INVITE sip:peer@example.invalid SIP/2.0", "INVITE", 1, "initial", "")
	send(time.Second, "CANCEL sip:peer@example.invalid SIP/2.0", "CANCEL", 1, "initial", "")
	send(time.Second, "SIP/2.0 200 OK", "CANCEL", 1, "initial", "first-peer")
	send(time.Second, "SIP/2.0 487 Request Terminated", "INVITE", 1, "initial", "first-peer")
	send(2*time.Second, "INVITE sip:peer@example.invalid SIP/2.0", "INVITE", 2, "next", "")
	send(3*time.Second, "SIP/2.0 200 OK", "INVITE", 2, "next", "second-peer")
	send(4*time.Second, "BYE sip:peer@example.invalid SIP/2.0", "BYE", 3, "hangup", "second-peer")
	packets = append(packets, offlineSIPPacket(t, sequence, []byte("padding\r\n"), at.Add(4*time.Second+voip.DefaultBYETimewait)))

	path := writeOfflineSIPExpiryCapture(t, packets...)
	session, err := indexOfflineDataset(context.Background(), testOfflineStorage(t), 79, OfflineAnalysisConfig{
		Inputs: []string{path}, VoIP: true, EventCapacity: 32, SIPConfig: *voip.GetConfig(),
	}, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, session.Close()) }()
	require.Len(t, session.Calls, 1)
	require.Equal(t, "ENDED", session.Calls[0].State)
	require.True(t, at.Equal(session.Calls[0].StartTime), "continuation retains the first attempt's lifetime")
	require.True(t, at.Add(4*time.Second).Equal(session.Calls[0].EndTime))
}
