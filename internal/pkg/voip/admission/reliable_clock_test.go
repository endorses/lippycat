package admission

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestReliableAdmissionProofUsesInstalledClock(t *testing.T) {
	for _, order := range []string{"response-first", "answer-first", "repeated-ack-first"} {
		for _, age := range []time.Duration{time.Minute - time.Nanosecond, time.Minute} {
			t.Run(order+"/"+age.String(), func(t *testing.T) {
				cfg := mediaadmission.DefaultConfig()
				cfg.Enabled, cfg.Mode, cfg.FailurePolicy = true, mediaadmission.ModeEnforce, mediaadmission.FailureClosed
				cfg.PendingTTL, cfg.RetryInterval = time.Minute, time.Hour
				receipt, observed := &replayTestClock{}, &replayTestClock{}
				receipt.set(time.Unix(1600000000, 0))
				start := time.Unix(1000000000, 0)
				observed.set(start)
				b, registry, controller := retirementWithClocks(t, cfg, receipt.now, observed.now)
				invite, response, ack := reliableSequence("clocked-prack")
				_ = submitDerivation(t, b, registry, invite)
				first, last := response, ack
				if order == "answer-first" {
					first, last = ack, response
				}
				if order == "repeated-ack-first" {
					_ = submitDerivation(t, b, registry, response)
					require.NoError(t, submitDerivation(t, b, registry, ack))
					first, last = ack, response
					first.CSeqNumber, first.ViaBranch, first.SDP = 3, "repeated-ack", nil
					first.Headers = map[string]string{"cseq": "3 PRACK", "rack": "102 1 INVITE"}
					last.Headers = map[string]string{"cseq": "1 INVITE", "require": "100rel", "rseq": "102"}
				}
				_ = submitDerivation(t, b, registry, first)
				// Neither a packet timestamp nor an independent jump in receipt
				// time changes the observation age of the unmatched descriptor.
				last.Timestamp = start.Add(48 * time.Hour)
				receipt.set(receipt.now().Add(24 * time.Hour))
				observed.set(start.Add(age))
				err := submitDerivation(t, b, registry, last)
				expired := age == cfg.PendingTTL
				if expired {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				assertDerivationState(t, b, controller, cfg.FailurePolicy, expired)
			})
		}
	}
}

func TestRetiredLifetimeGuardUsesIndependentReceiptClock(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.RetryInterval = true, time.Hour
	receipt, observed := &replayTestClock{}, &replayTestClock{}
	base := time.Unix(1600000000, 0)
	receipt.set(base)
	observed.set(base)
	b, registry, _ := retirementWithClocks(t, cfg, receipt.now, observed.now)
	retireObservationPair(t, b, registry, "retired-clocked-call")
	guards := b.cfg.Metadata.Stats().ReplayContexts
	require.Positive(t, guards)
	observed.set(base.Add(24 * time.Hour))
	receipt.set(base.Add(cfg.ReplayWindow - time.Nanosecond))
	require.NoError(t, b.retrySelected())
	require.Equal(t, guards, b.cfg.Metadata.Stats().ReplayContexts)
	receipt.set(base.Add(cfg.ReplayWindow))
	require.NoError(t, b.retrySelected())
	require.Zero(t, b.cfg.Metadata.Stats().ReplayContexts)
}
