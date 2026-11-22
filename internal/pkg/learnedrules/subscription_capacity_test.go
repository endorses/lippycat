package learnedrules

import (
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestSubscriptionBufferRepresentability(t *testing.T) {
	maximum := int(^uint(0)>>1) / int(unsafe.Sizeof(Change{}))
	for _, capacity := range []int{1, 64, maximum} {
		require.NoError(t, ValidateSubscriptionBuffer(capacity))
	}
	for _, capacity := range []int{-1, 0, maximum + 1, int(^uint(0) >> 1)} {
		require.ErrorIs(t, ValidateSubscriptionBuffer(capacity), ErrInvalid)
	}
}

func TestSubscriptionBufferConstructorRejectsBeforeClock(t *testing.T) {
	registry, err := NewRegistry(diagnosticAdapter("diagnostic"))
	require.NoError(t, err)
	config := Config{ProcessorID: "processor", Registry: registry, MaxRules: 1, MaxBytes: 1024,
		MaxEndpoints: 1, MaxEndpointsPerRule: 1, MaxSubscribers: 1,
		SubscriptionBuffer: int(^uint(0) >> 1), MaxLifetime: time.Minute,
		Clock: subscriptionForbiddenClock{}}
	store, err := New(config)
	require.ErrorIs(t, err, ErrInvalid)
	require.Nil(t, store)
	// The arithmetic bound is not an eager channel allocation or a new cap.
	config.SubscriptionBuffer = int(^uint(0)>>1) / int(unsafe.Sizeof(Change{}))
	config.Clock = nil
	store, err = New(config)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

type subscriptionForbiddenClock struct{}

func (subscriptionForbiddenClock) Now() time.Time { panic("invalid config reached store clock") }
func (subscriptionForbiddenClock) Elapsed() time.Duration {
	panic("invalid config reached store clock")
}
