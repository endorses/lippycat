//go:build hunter || all

package connection

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestFiniteSourceFaultHealthDoesNotCancelDeliveryConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sourceFault atomic.Bool
	m := &Manager{ctx: ctx, config: Config{HasSourceFault: sourceFault.Load}, statsCollector: &mockStatsCollector{captured: 100}}
	m.setSelection("connected", "", "")
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, m.calculateStatus())
	sourceFault.Store(true)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
	require.NoError(t, ctx.Err(), "health publication must preserve final custody delivery")
	cancel()
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
}
