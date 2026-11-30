package filtering

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

type subscriptionCapabilityBarrier struct {
	hunters          *hunter.Manager
	entered, release chan struct{}
	once             sync.Once
}

func (b *subscriptionCapabilityBarrier) GetCapabilities(id string) *management.HunterCapabilities {
	caps := b.hunters.GetCapabilities(id)
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return caps
}

func TestFilterSubscriptionRechecksOwnerAfterSnapshotCapabilityLookup(t *testing.T) {
	for _, transition := range []string{"replace", "cancel"} {
		t.Run(transition, func(t *testing.T) {
			hunters := hunter.NewManager("central", 1, nil)
			first := bytes.Repeat([]byte{1}, filterregistration.GenerationSize)
			_, _, err := hunters.Register("edge", "old", nil, nil, hunter.ForwardingContract{FilterSubscriptionGeneration: first})
			require.NoError(t, err)
			b := &subscriptionCapabilityBarrier{hunters: hunters, entered: make(chan struct{}), release: make(chan struct{})}
			resume := sync.OnceFunc(func() { close(b.release) })
			defer resume()
			m := NewManager("", nil, b, nil, nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			existing := m.AddChannel("edge")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			guard, err := hunters.PinFilterSubscription(ctx, "edge", first, nil)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				_, _, err := m.SubscribeSnapshotGuarded("edge", guard)
				done <- err
			}()
			select {
			case <-b.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("snapshot never read hunter capabilities")
			}
			next := first
			want := context.Canceled
			if transition == "replace" {
				next = bytes.Repeat([]byte{2}, filterregistration.GenerationSize)
				published := make(chan error, 1)
				go func() {
					_, _, err := hunters.Register("edge", "fresh", nil, nil, hunter.ForwardingContract{FilterSubscriptionGeneration: next})
					published <- err
				}()
				select {
				case err := <-published:
					require.NoError(t, err)
				case <-time.After(3 * time.Second):
					t.Fatal("capability lookup blocked registration publication")
				}
				want = hunter.ErrFilterSubscriptionRetired
			} else {
				cancel()
			}
			resume()
			require.ErrorIs(t, <-done, want)
			select {
			case <-existing:
				t.Fatal("failed admission displaced the existing subscriber")
			default:
			}

			fresh, err := hunters.PinFilterSubscription(t.Context(), "edge", next, nil)
			require.NoError(t, err)
			channel, _, err := m.SubscribeSnapshotGuarded("edge", fresh)
			require.NoError(t, err)
			_, _, err = m.SubscribeSnapshotGuarded("edge", guard)
			require.ErrorIs(t, err, want)
			_, err = m.Update(&management.Filter{Id: "policy", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "udp"})
			require.NoError(t, err)
			select {
			case update := <-channel:
				require.Equal(t, "policy", update.GetFilter().GetId())
			case <-time.After(3 * time.Second):
				t.Fatal("current subscriber did not receive its policy update")
			}
		})
	}
}

func TestFilterSubscriptionStoreFaultPrecedesChannelInstallation(t *testing.T) {
	store := &transactionPersistence{}
	m := NewManager("", store, nil, nil, nil)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	store.fail = &securestore.CommitError{Outcome: securestore.Uncertain, Op: "test", Err: errors.New("private persistence failure")}
	_, err := m.Update(&management.Filter{Id: "policy", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "udp"})
	require.Error(t, err)
	hunters := hunter.NewManager("central", 1, nil)
	owner, err := hunters.PinFilterSubscription(t.Context(), "edge", nil, nil)
	require.NoError(t, err)
	ch, snapshot, err := m.SubscribeSnapshotGuarded("edge", owner)
	require.ErrorIs(t, err, ErrFilterStoreFault)
	require.Nil(t, snapshot)
	require.Empty(t, m.channels)
	_, open := <-ch
	require.False(t, open)
}

type heldFilterDelivery struct {
	SubscriptionOwner
	outcome chan bool
	resume  chan struct{}
}

func (o *heldFilterDelivery) RecordDelivery(failed bool) bool {
	o.outcome <- failed
	<-o.resume
	return o.SubscriptionOwner.RecordDelivery(failed)
}

func TestDelayedFilterDeliveryCannotCreditReplacementHunter(t *testing.T) {
	for _, operation := range []string{"enqueue", "scope removal timeout"} {
		t.Run(operation, func(t *testing.T) {
			hunters := hunter.NewManager("central", 1, nil)
			initial := bytes.Repeat([]byte{1}, filterregistration.GenerationSize)
			_, _, err := hunters.Register("edge", "first", nil, nil, hunter.ForwardingContract{FilterSubscriptionGeneration: initial})
			require.NoError(t, err)
			owner, err := hunters.PinFilterSubscription(t.Context(), "edge", initial, nil)
			require.NoError(t, err)
			hold := &heldFilterDelivery{SubscriptionOwner: owner, outcome: make(chan bool, 1), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(hold.resume) })
			defer release()
			m := NewManager("", nil, hunters, func(string, bool) { t.Error("network delivery updated counters by hunter ID") }, nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			candidate := &management.Filter{Id: "policy", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "udp", TargetHunters: []string{"edge"}}
			_, err = m.Update(candidate)
			require.NoError(t, err)
			ch, _, err := m.SubscribeSnapshotGuarded("edge", hold)
			require.NoError(t, err)
			wantFailure := operation == "scope removal timeout"
			if wantFailure {
				for range cap(ch) {
					ch <- &management.FilterUpdate{}
				}
				candidate.TargetHunters = []string{"other"}
			} else {
				candidate.Pattern = "tcp"
			}

			type result struct {
				updated uint32
				err     error
			}
			done := make(chan result, 1)
			go func() {
				count, err := m.Update(candidate)
				done <- result{count, err}
			}()
			select {
			case failed := <-hold.outcome:
				require.Equal(t, wantFailure, failed)
			case <-time.After(5 * time.Second):
				t.Fatal("distribution never reached its delivery outcome")
			}
			next := bytes.Repeat([]byte{2}, filterregistration.GenerationSize)
			_, _, err = hunters.Register("edge", "replacement", nil, nil, hunter.ForwardingContract{FilterSubscriptionGeneration: next})
			require.NoError(t, err)
			hunters.UpdateFilterFailure("edge", true)
			before, timestamp := hunters.GetFilterFailures("edge")
			release()
			delivered := <-done
			require.NoError(t, delivered.err)
			require.Zero(t, delivered.updated)
			count, after := hunters.GetFilterFailures("edge")
			require.Equal(t, before, count)
			require.Equal(t, timestamp, after)
		})
	}
}
