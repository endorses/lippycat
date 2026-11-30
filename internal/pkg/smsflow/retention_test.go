package smsflow

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func boundController(t *testing.T, config Config, owner *sipretention.Owner) *Controller {
	t.Helper()
	c := newController(t, config)
	require.NoError(t, c.SetSIPRetention(owner))
	return c
}
func TestControllerRetentionBindingAndIndependentAxes(t *testing.T) {
	for _, axis := range []string{"payload", "metadata"} {
		t.Run(axis, func(t *testing.T) {
			p, m := uint64(1<<20), uint64(1<<20)
			want := sipretention.ErrPayloadFull
			if axis == "payload" {
				p = 1
			} else {
				m = 4096
				want = sipretention.ErrMetadataFull
			}
			owner := sipretention.New(p, m)
			c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
			require.NoError(t, c.SetSIPRetention(owner))
			delivered, discarded := 0, 0
			ok, err := c.Process(Entry{Result: request("axis", 1, textMessage("secret")), Deliver: func(pipeline.SIPResult) error { delivered++; return nil }, Discard: func() { discarded++ }})
			require.False(t, ok)
			require.ErrorIs(t, err, want)
			require.Zero(t, delivered)
			require.Equal(t, 1, discarded)
			require.Error(t, c.SetSIPRetention(sipretention.New(0, 0)))
			c.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}
func TestControllerRetentionOwnsQueuedCopiesAndRejectedKeysUntilExpiry(t *testing.T) {
	owner := sipretention.New(0, 0)
	c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
	r := request(strings.Repeat("call", 8), 1, partMessage(1, "se"))
	r.Headers = map[string]string{"From": "original"}
	r.MatchedFilterIDs = []string{"filter"}
	r.Lifecycle = []pipeline.CallLifecycleObservation{{Reason: "original"}}
	r.Body = []byte("original")
	rec := &recorder{}
	require.False(t, process(t, c, rec.entry("first", r)))
	var queued pipeline.SIPResult
	for _, d := range c.transactions {
		require.Len(t, d.entries, 1)
		queued = d.entries[0].Result
	}
	r.Body[0] = 'x'
	r.Headers["From"] = "changed"
	r.MatchedFilterIDs[0] = "changed"
	r.Lifecycle[0].Reason = "changed"
	r.SMS.Text = "changed"
	require.Equal(t, "original", string(queued.Body))
	require.Equal(t, "original", queued.Headers["From"])
	require.Equal(t, "filter", queued.MatchedFilterIDs[0])
	require.Equal(t, "original", queued.Lifecycle[0].Reason)
	require.Equal(t, "se", queued.SMS.Text)
	require.False(t, unsafe.StringData(r.CallID) == unsafe.StringData(queued.CallID))
	for _, d := range c.transactions {
		c.reject(d)
	}
	before := owner.Snapshot()
	require.Positive(t, before.MetadataBytes)
	require.Len(t, c.transactions, 1)
	c.Expire(observationTime.Add(5 * time.Minute))
	require.Empty(t, c.transactions)
	after := owner.Snapshot()
	require.Less(t, after.MetadataBytes, before.MetadataBytes)
	require.Positive(t, after.MetadataBytes, "empty index backing remains owned")
	c.Reset()
	require.Empty(t, c.transactions)
	c.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestControllerRetentionHeldThroughDeliveryAndConcurrentReset(t *testing.T) {
	owner := sipretention.New(0, 0)
	c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
	entered, resume, processed, reset := make(chan struct{}), make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		_, err := c.Process(Entry{Result: request("callback", 1, textMessage("secret")), Deliver: func(r pipeline.SIPResult) error { close(entered); <-resume; return nil }})
		processed <- err
	}()
	<-entered
	require.Positive(t, owner.Snapshot().PayloadBytes)
	go func() { c.Reset(); close(reset) }()
	select {
	case <-reset:
		t.Fatal("Reset completed while callback owns result")
	default:
	}
	close(resume)
	require.NoError(t, <-processed)
	<-reset
	c.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestControllerControlReplacementPrechargesAllClonedKeys(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
	first := strings.Repeat("first", 10)
	second := "second"
	d := c.newDecision(first, observationTime)
	require.NotNil(t, d)
	m := control("control", 17).SMS
	_, err := c.control(nil, "scope", first, d, m)
	require.NoError(t, err)
	next := c.newDecision(second, observationTime)
	require.NotNil(t, next)
	rk := reference("scope", m, true)
	cost := uint64(len(rk)) + uint64(unsafe.Sizeof([]string(nil))) + 2*uint64(unsafe.Sizeof("")) + 2*8*uint64(unsafe.Sizeof(uintptr(0))) + uint64(len(second)+len(first)) + sipretention.ClaimMetadataBytes + sipretention.LeaseMetadataBytes
	state := owner.Snapshot()
	free := state.MetadataLimit - state.MetadataBytes
	blocker, err := owner.TryReserve(0, free-(cost-1)-sipretention.ClaimMetadataBytes-sipretention.LeaseMetadataBytes)
	require.NoError(t, err)
	_, err = c.control(nil, "scope", second, next, m)
	require.ErrorIs(t, err, sipretention.ErrMetadataFull)
	require.Equal(t, []string{first}, c.controls[rk])
	require.True(t, next.rejected)
	blocker.Release()
	c.Close()
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestControllerRejectedDecisionIndexBackingRemainsUntilReset(t *testing.T) {
	owner := sipretention.New(0, 0)
	c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
	baseline := owner.Snapshot().MetadataBytes
	rec := &recorder{}
	require.False(t, process(t, c, rec.entry("reject", request("rejected", 1, textMessage("other")))))
	require.Len(t, c.transactions, 1)
	before := owner.Snapshot().MetadataBytes
	c.Expire(observationTime.Add(5 * time.Minute))
	require.Empty(t, c.transactions)
	after := owner.Snapshot().MetadataBytes
	require.Less(t, after, before)
	require.Greater(t, after, baseline)
	c.Reset()
	require.Equal(t, baseline, owner.Snapshot().MetadataBytes)
	c.Close()
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestControllerWorkspaceRefusalDoesNotPoisonUnrelatedPending(t *testing.T) {
	owner := sipretention.New(0, 0)
	c := boundController(t, Config{Keywords: []string{"secret"}}, owner)
	rec := &recorder{}
	require.False(t, process(t, c, rec.entry("first", request("first", 1, partMessage(1, "se")))))
	blocker, err := owner.TryReserve(owner.Snapshot().PayloadLimit-owner.Snapshot().PayloadBytes, 0)
	require.NoError(t, err)
	ok, err := c.Process(rec.entry("refused", request("unrelated", 1, textMessage("secret"))))
	require.False(t, ok)
	require.True(t, errors.Is(err, sipretention.ErrPayloadFull))
	require.Equal(t, 1, c.Stats().PendingMessages)
	blocker.Release()
	c.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
