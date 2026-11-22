package cmdutil

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type publisherTestSource struct {
	HunterID, Interface  string
	Domain, HunterDomain uint32
}
type publisherTestConfig struct {
	mediarules.Settings
	Sources                    []publisherTestSource
	TrailingGrace, CallTimeout time.Duration
}

func publisherTarget(t *testing.T) publisherTestConfig {
	t.Helper()
	settings, err := (mediarules.Settings{}).Normalize()
	require.NoError(t, err)
	return publisherTestConfig{Settings: settings, Sources: []publisherTestSource{{HunterID: "retained", Interface: "original", Domain: 7}}, TrailingGrace: time.Second, CallTimeout: time.Minute}
}
func publisherValues(raw any) *viper.Viper {
	v := viper.New()
	v.Set(mediaRuleTestPrefix, raw)
	return v
}

func TestMediaRulePublisherSourceWidthsTypedListsAndIgnoredFields(t *testing.T) {
	row := publisherTestSource{HunterID: "*", Interface: "eth0", Domain: math.MaxUint32, HunterDomain: 0}
	for _, sources := range []any{
		[]publisherTestSource{row}, []*publisherTestSource{&row},
		[]any{map[string]any{"hunter_id": "*", "interface": "eth0", "domain": uint64(math.MaxUint32), "hunter_domain": "0", "ignored": []any{false}}},
		[]any{map[string]any{"HUNTER_ID": "*", "Interface": "eth0", "Domain": "4294967295", "Hunter_Domain": uint32(0)}},
	} {
		target := publisherTarget(t)
		require.NoError(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": sources, "trailing_grace": uint32(0), "call_timeout": "0s"}), mediaRuleTestPrefix, &target))
		require.Equal(t, []publisherTestSource{row}, target.Sources)
		require.Zero(t, target.TrailingGrace)
		require.Zero(t, target.CallTimeout)
	}
	for _, sources := range []any{[]any{}, []publisherTestSource{}, ([]publisherTestSource)(nil)} {
		target := publisherTarget(t)
		require.NoError(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": sources}), mediaRuleTestPrefix, &target))
		require.Empty(t, target.Sources, "an explicit empty list clears the base")
	}
	target := publisherTarget(t)
	want := target
	require.NoError(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"enabled": false}), mediaRuleTestPrefix, &target))
	require.Equal(t, want, target, "omitted options retain the typed base")
	input := []*publisherTestSource{&row}
	require.NoError(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": input}), mediaRuleTestPrefix, &target))
	row.HunterID, row.Domain = "mutated", 2
	require.Equal(t, "*", target.Sources[0].HunterID)
	require.EqualValues(t, uint32(math.MaxUint32), target.Sources[0].Domain)
}

func TestMediaRulePublisherRejectsSourceCoercionWithoutMutation(t *testing.T) {
	for _, key := range []string{"domain", "hunter_domain", "hunter_id", "interface"} {
		values := []any{nil, true, 1.5, []any{1}}
		if key == "domain" || key == "hunter_domain" {
			values = append(values, 1.0, -1, uint64(math.MaxUint32)+1, "+1", "-0", "0x10", "4294967296")
		} else {
			values = append(values, 1, "")
		}
		for _, raw := range values {
			target := publisherTarget(t)
			want := target
			row := map[string]any{"hunter_id": "edge", "interface": "eth0"}
			row[key] = raw
			err := DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": []any{row}}), mediaRuleTestPrefix, &target)
			require.ErrorContains(t, err, mediaRuleTestPrefix+".sources")
			require.Equal(t, want, target)
		}
	}
	for _, raw := range []any{nil, true, "eth0", map[string]any{"hunter_id": "edge", "interface": "eth0"}, []any{nil}, []*publisherTestSource{nil}} {
		target := publisherTarget(t)
		want := target
		require.ErrorContains(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": raw}), mediaRuleTestPrefix, &target), ".sources")
		require.Equal(t, want, target)
	}
	target := publisherTarget(t)
	target.MaxEndpoints = 1
	want := target
	row := publisherTestSource{HunterID: "edge", Interface: "eth0"}
	require.ErrorContains(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": []publisherTestSource{row, row}}), mediaRuleTestPrefix, &target), "capacity")
	require.Equal(t, want, target)
}

func TestMediaRulePublisherDurationBoundsAtomicCommitAndWrongTargets(t *testing.T) {
	row := publisherTestSource{HunterID: "new", Interface: "eth1"}
	for _, field := range []string{"trailing_grace", "call_timeout"} {
		for _, raw := range []any{nil, true, 1.0, -1, uint64(math.MaxUint64), "0.1ns", "-0.1ns", "-1s", "99999999999999999h"} {
			target := publisherTarget(t)
			want := target
			err := DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": []publisherTestSource{row}, field: raw}), mediaRuleTestPrefix, &target)
			require.ErrorContains(t, err, mediaRuleTestPrefix+"."+field)
			require.Equal(t, want, target, "no partially replaced sources on a later option error")
		}
	}
	target := publisherTarget(t)
	require.NoError(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"trailing_grace": time.Duration(math.MaxInt64), "call_timeout": uint64(math.MaxInt64)}), mediaRuleTestPrefix, &target))
	require.Equal(t, time.Duration(math.MaxInt64), target.TrailingGrace)
	require.Equal(t, time.Duration(math.MaxInt64), target.CallTimeout)
	for _, bad := range []any{nil, 1, new(int), &struct{}{}, &struct{ *mediarules.Settings }{}} {
		require.NotPanics(t, func() {
			require.Error(t, DecodeMediaRulePublisherOptions(publisherValues(map[string]any{"sources": []publisherTestSource{row}}), mediaRuleTestPrefix, bad))
		})
	}
}
