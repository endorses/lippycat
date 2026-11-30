package pipeline

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestObservationNowKeepsDefaultScheduler(t *testing.T) {
	timeOrigin := time.Unix(100, 0)
	clock := WithObservationNow(nil, func() time.Time { return timeOrigin })
	require.Equal(t, timeOrigin, clock.Now())
	ticker := clock.NewTicker(time.Hour)
	require.NotNil(t, ticker.C())
	ticker.Stop()
	require.Nil(t, WithObservationNow(nil, nil))
}
