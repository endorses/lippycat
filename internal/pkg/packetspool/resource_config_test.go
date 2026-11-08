package packetspool

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResourceValidationWithoutStoreOwnership(t *testing.T) {
	resources, err := (Config{MaxBytes: math.MaxUint64, MaxAge: time.Duration(math.MaxInt64)}).ValidateResources()
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), resources.MaxBytes)
	require.Equal(t, time.Duration(math.MaxInt64), resources.MaxAge)
	require.Equal(t, uint64(4<<20), resources.MaxRecordBytes)
	require.Equal(t, uint64(16<<20), resources.MaxReadBytes)
	require.Equal(t, 4096, resources.MaxRecords)
	require.Equal(t, 4096, resources.MaxLossRanges)
	require.Nil(t, resources.Clock)
	require.Empty(t, resources.Directory)
	require.Nil(t, resources.Keys)
	_, err = resources.Validate()
	require.Error(t, err, "full ownership validation remains mandatory")
	resources, err = (Config{MaxRecordBytes: 32 << 20, MaxRecords: 65536, MaxLossRanges: 65536}).ValidateResources()
	require.NoError(t, err)
	require.Equal(t, uint64(32<<20), resources.MaxReadBytes, "zero retrieval bound follows the larger record bound")
}
