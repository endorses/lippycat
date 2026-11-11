package logstream

import (
	"encoding/json"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNativeTimestampNumbersDoNotWrapWideDates(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   time.Time
		tsv  string
		json float64
	}{
		{"epoch", time.Unix(0, 0), "0.000000", 0},
		{"Go zero", time.Time{}, "-62135596800.000000", -62135596800},
		{"year zero", time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), "-62167219200.000000", -62167219200},
		{"year 2500", time.Date(2500, 1, 1, 0, 0, 0, 125000000, time.UTC), "16725225600.125000", 16725225600.125},
		{"year 1600", time.Date(1600, 1, 1, 0, 0, 0, 125000000, time.UTC), "-11676095999.875000", -11676095999.875},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.tsv, formatTSV(tc.at))
			encoded, err := json.Marshal(jsonValue(tc.at))
			require.NoError(t, err)
			var decoded float64
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			require.Equal(t, tc.json, decoded)
		})
	}
}

func TestRepresentableTimestampFormattingRemainsCompatible(t *testing.T) {
	for _, nanos := range []int64{math.MinInt64, -1234567890, -1, 0, 1, 1700000000987654321, math.MaxInt64} {
		at := time.Unix(0, nanos)
		prior := float64(nanos) / 1e9
		require.Equal(t, strconv.FormatFloat(prior, 'f', 6, 64), formatTSV(at))
		require.Equal(t, prior, jsonValue(at))
	}
}
