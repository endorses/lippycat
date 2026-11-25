//go:build tap || all

package tap

import (
	"context"
	"maps"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type tapMediaAdmissionKey struct{}
type tapMediaAdmissionCandidate struct{ config *mediaadmission.Config }

func prepareTapMediaAdmission(cmd *cobra.Command) error {
	clearTapMediaAdmission(cmd)
	config, err := resolveTapMediaAdmission(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapMediaAdmissionKey{}, &tapMediaAdmissionCandidate{config: &config}))
	return nil
}

func clearTapMediaAdmission(cmd *cobra.Command) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(tapMediaAdmissionKey{}).(*tapMediaAdmissionCandidate); ok {
			candidate.config = nil
		}
	}
}

func tapMediaAdmissionConfig(cmd *cobra.Command) (mediaadmission.Config, error) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(tapMediaAdmissionKey{}).(*tapMediaAdmissionCandidate); ok && candidate.config != nil {
			config := *candidate.config
			candidate.config = nil
			config.InterfaceDomains = maps.Clone(config.InterfaceDomains)
			return config, nil
		}
	}
	return resolveTapMediaAdmission(cmd)
}

func resolveTapMediaAdmission(cmd *cobra.Command) (mediaadmission.Config, error) {
	config, err := cmdutil.ReadMediaAdmissionConfig(viper.GetViper(), "tap.voip.rtp_ebpf", cmd.Flags())
	if err != nil {
		return config, err
	}
	return config, admissionintegration.ValidateConfig(config)
}
