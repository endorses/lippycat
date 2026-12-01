//go:build tap || all

package tap

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	tapForwardModeSetting = cmdutil.StringSetting{
		Key: "tap.forward_mode", Flag: "forward-mode", Default: "packets",
		Environment: "LIPPYCAT_TAP_FORWARD_MODE", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventDeliverySetting = cmdutil.StringSetting{
		Key: "tap.events.delivery_profile", Flag: "event-delivery-profile", Default: "reliable",
		Environment: "LIPPYCAT_TAP_EVENTS_DELIVERY_PROFILE", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventExhaustionSetting = cmdutil.StringSetting{
		Key: "tap.events.spool.exhaustion_policy", Flag: "event-spool-exhaustion-policy", Default: "drop_oldest",
		Environment: "LIPPYCAT_TAP_EVENTS_SPOOL_EXHAUSTION_POLICY", EnvironmentPrefix: "LIPPYCAT",
	}
)

type tapEventUpstreamChoices struct {
	mode, delivery, exhaustion string
	fallback                   bool
}

func resolveTapEventChoice(setting cmdutil.StringSetting, normalize func(string) (string, error), allowed string) (string, error) {
	text, err := setting.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return "", err
	}
	// The shared normalizers supply hunter defaults for empty input. Tap rejects
	// an explicitly empty choice; StringSetting already supplies omitted defaults.
	value, err := normalize(text)
	if text == "" || err != nil {
		return "", fmt.Errorf("%s must be %s", setting.Key, allowed)
	}
	return value, nil
}

func resolveTapEventUpstreamChoices() (tapEventUpstreamChoices, error) {
	var choices tapEventUpstreamChoices
	var err error
	choices.mode, err = resolveTapEventChoice(tapForwardModeSetting, hunterconfig.NormalizeForwardMode, "packets or events")
	if err != nil {
		return choices, err
	}
	choices.delivery, err = resolveTapEventChoice(tapEventDeliverySetting, hunterconfig.NormalizeEventDeliveryProfile, "reliable or memory-only")
	if err != nil {
		return choices, err
	}
	choices.exhaustion, err = resolveTapEventChoice(tapEventExhaustionSetting, hunterconfig.NormalizeEventSpoolExhaustionPolicy, "drop_oldest or drop_new")
	if err != nil {
		return choices, err
	}
	choices.fallback, err = resolveTapEventFallback(choices.mode)
	return choices, err
}

func (c tapEventUpstreamChoices) apply(config *processor.Config) {
	config.UpstreamForwardMode = c.mode
	config.UpstreamEventDeliveryProfile = c.delivery
	config.UpstreamEventSpoolExhaustionPolicy = c.exhaustion
	config.UpstreamEventFallbackToPackets = c.fallback
}

type tapEventChoicesKey struct{}

func prepareTapEventUpstream(cmd *cobra.Command) error {
	choices, err := resolveTapEventUpstreamChoices()
	if err != nil {
		return err
	}
	if err := validateEventAccessIntent(cmd, choices); err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapEventChoicesKey{}, choices))
	return nil
}

func tapPreparedEventUpstream(cmd *cobra.Command) *tapEventUpstreamChoices {
	if ctx := cmd.Context(); ctx != nil {
		if choices, ok := ctx.Value(tapEventChoicesKey{}).(tapEventUpstreamChoices); ok {
			return &choices
		}
	}
	return nil
}
