//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const tapPacketDedupKey = "tap.packet_dedup"

var (
	tapPacketDedupEnabled = cmdutil.BoolSetting{
		Key: tapPacketDedupKey + ".enabled", Environment: "LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", EnvironmentPrefix: "LIPPYCAT",
	}
	tapPacketDedupEntries = cmdutil.CountSetting{
		Key: tapPacketDedupKey + ".max_entries", Environment: "LIPPYCAT_TAP_PACKET_DEDUP_MAX_ENTRIES", EnvironmentPrefix: "LIPPYCAT",
	}
	tapPacketDedupBytes = cmdutil.Uint64Setting{
		Key: tapPacketDedupKey + ".max_bytes", Environment: "LIPPYCAT_TAP_PACKET_DEDUP_MAX_BYTES", EnvironmentPrefix: "LIPPYCAT",
	}
)

func resolveTapPacketDedup(v *viper.Viper) (packetdedup.Settings, error) {
	var settings packetdedup.Settings
	lookup := *v
	lookup.SetEnvPrefix("LIPPYCAT")
	lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	rawSection := lookup.Get(tapPacketDedupKey)
	section, ok := rawSection.(map[string]any)
	if !ok && (rawSection != nil || cmdutil.SelectedConfigExplicitlyNull(v, tapPacketDedupKey)) {
		return settings, fmt.Errorf("%s must be a configuration object", tapPacketDedupKey)
	}

	var err error
	settings.Enabled, err = tapPacketDedupEnabled.Resolve(v, nil)
	if err != nil {
		return settings, err
	}
	settings.MaxEntries, err = tapPacketDedupEntries.Resolve(v, nil)
	if err != nil {
		return settings, err
	}
	bytes, err := tapPacketDedupBytes.Resolve(v, nil)
	if err != nil {
		return settings, err
	}
	if bytes > math.MaxInt64 {
		return settings, fmt.Errorf("%s exceeds the int64 byte range", tapPacketDedupBytes.Key)
	}
	settings.MaxBytes = int64(bytes)

	const windowKey = tapPacketDedupKey + ".window"
	var window any
	if text, present := os.LookupEnv("LIPPYCAT_TAP_PACKET_DEDUP_WINDOW"); present {
		window = text
	} else {
		if value, present := section["window"]; cmdutil.SelectedConfigExplicitlyNull(v, windowKey) || (present && value == nil) {
			return settings, invalidTapPacketDedupWindow()
		}
		window = lookup.Get(windowKey)
	}
	settings.Window, err = parseTapPacketDedupWindow(window)
	return settings, err
}

func parseTapPacketDedupWindow(raw any) (time.Duration, error) {
	switch value := raw.(type) {
	case nil:
		return 0, nil
	case time.Duration:
		if value >= 0 {
			return value, nil
		}
	case string:
		duration, err := time.ParseDuration(value)
		if err == nil && !strings.HasPrefix(value, "-") &&
			(duration > 0 || !strings.ContainsAny(value, "123456789")) {
			return duration, nil
		}
	default:
		if count, err := (cmdutil.CountSetting{Key: tapPacketDedupKey + ".window"}).Parse(raw); err == nil && count == 0 {
			return 0, nil
		}
	}
	return 0, invalidTapPacketDedupWindow()
}

func invalidTapPacketDedupWindow() error {
	return fmt.Errorf("%s.window must be a non-negative Go duration with units or zero for the default", tapPacketDedupKey)
}

type tapPacketDedupContextKey struct{}

func prepareTapPacketDedup(cmd *cobra.Command) error {
	settings, err := resolveTapPacketDedup(viper.GetViper())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapPacketDedupContextKey{}, settings))
	return nil
}

func tapPreparedPacketDedup(cmd *cobra.Command) *packetdedup.Settings {
	if ctx := cmd.Context(); ctx != nil {
		if settings, ok := ctx.Value(tapPacketDedupContextKey{}).(packetdedup.Settings); ok {
			return &settings
		}
	}
	return nil
}
