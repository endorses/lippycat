//go:build tap || all

package tap

import (
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func resolveTapVoIPCompletion(v *viper.Viper, flags *pflag.FlagSet) (processor.CallCompletionMonitorConfig, error) {
	defaults := processor.DefaultCallCompletionMonitorConfig()
	var config processor.CallCompletionMonitorConfig
	var err error
	config.GracePeriod, err = tapCompletionDuration(v, flags, "tap.per_call_pcap.grace_period", "pcap-grace-period", defaults.GracePeriod)
	if err != nil {
		return config, err
	}
	config.GracePeriod = effectiveTapVoIPGrace(config.GracePeriod)
	config.ClosedCallTTL, err = tapCompletionDuration(v, flags, "tap.per_call_pcap.closed_call_ttl", "pcap-closed-call-ttl", defaults.ClosedCallTTL)
	if err != nil {
		return config, err
	}
	config.RetryWindow, err = tapCompletionDuration(v, flags, "tap.voip.sip_retry_window", "sip-retry-window", defaults.RetryWindow)
	if err != nil {
		return config, err
	}
	const diversionKey = "tap.voip.sip_diversion_window"
	config.DiversionWindow, err = tapCompletionDuration(v, flags, diversionKey, "sip-diversion-window", defaults.DiversionWindow)
	if err != nil {
		return config, err
	}
	if config.DiversionWindow < 0 {
		return config, fmt.Errorf("%s must be non-negative", diversionKey)
	}
	return config, nil
}

func tapCompletionDuration(v *viper.Viper, flags *pflag.FlagSet, key, flag string, fallback time.Duration) (time.Duration, error) {
	invalid := fmt.Errorf("%s must be a duration or an integer number of nanoseconds", key)
	if flags != nil && flags.Lookup(flag) != nil && flags.Changed(flag) {
		duration, err := flags.GetDuration(flag)
		if err != nil {
			return 0, invalid
		}
		return duration, nil
	}
	env := "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
	if text, present := os.LookupEnv(env); present {
		duration, err := time.ParseDuration(text)
		if err != nil {
			return 0, fmt.Errorf("%s must be a Go duration with units or zero", key)
		}
		return duration, nil
	}
	lookup := *v
	lookup.SetEnvPrefix("LIPPYCAT")
	lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	if cmdutil.SelectedConfigExplicitlyNull(v, key) {
		return 0, invalid
	}
	raw, present, err := cmdutil.SelectedNativeSetting(&lookup, key)
	if err != nil || present && raw == nil {
		return 0, invalid
	}
	if !present {
		raw = lookup.Get(key)
		if raw == nil {
			return fallback, nil
		}
	}
	if text, ok := raw.(string); ok {
		duration, err := time.ParseDuration(text)
		if err != nil && !strings.ContainsAny(text, "nsuµmh") {
			// Legacy Viper configuration also accepts decimal nanoseconds in
			// quoted strings. Newly supported environment values use Go syntax.
			duration, err = time.ParseDuration(text + "ns")
		}
		if err != nil {
			return 0, invalid
		}
		return duration, nil
	}
	// Viper's duration flags and programmatic settings may have a named
	// integer type. Keep integer nanoseconds exact, including the signed range.
	value := reflect.ValueOf(raw)
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return time.Duration(value.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if ns := value.Uint(); ns <= math.MaxInt64 {
			return time.Duration(ns), nil
		}
	}
	return 0, invalid
}
