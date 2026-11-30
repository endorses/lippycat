package capture

import "github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"

// Clone detaches the optional typed scalar settings from the caller. Backend
// interfaces and callbacks retain their existing ownership contracts.
func (options CaptureOptions) Clone() CaptureOptions {
	options.LivePredicate = options.LivePredicate.Clone()
	options.OfflinePredicate = options.OfflinePredicate.Clone()
	if options.OfflineReaderLimits != nil {
		value := *options.OfflineReaderLimits
		options.OfflineReaderLimits = &value
	}
	if options.Promiscuous != nil {
		value := *options.Promiscuous
		options.Promiscuous = &value
	}
	if options.KernelBufferBytes != nil {
		value := *options.KernelBufferBytes
		options.KernelBufferBytes = &value
	}
	if options.ReadTimeoutMS != nil {
		value := *options.ReadTimeoutMS
		options.ReadTimeoutMS = &value
	}
	if options.ESPConfig != nil {
		value := *options.ESPConfig
		options.ESPConfig = &value
	}
	return options
}

func cloneCaptureOptions(options []CaptureOptions) []CaptureOptions {
	clones := make([]CaptureOptions, len(options))
	for i, option := range options {
		clones[i] = option.Clone()
	}
	return clones
}

func validateTypedCaptureOptions(options []CaptureOptions) error {
	for _, option := range options {
		if option.OfflinePredicate != nil {
			return newStartupError("", "configure capture filter", nil, "structured offline predicates require finite file capture")
		}
		if option.OfflineReaderLimits != nil {
			if _, err := option.OfflineReaderLimits.Resolve(); err != nil {
				return err
			}
		}
		if option.KernelBufferBytes != nil {
			if _, err := pcaptypes.ResolveKernelBufferBytes(*option.KernelBufferBytes); err != nil {
				return newStartupError("", "configure kernel buffer", err, "invalid capture kernel buffer")
			}
		}
		if option.ReadTimeoutMS != nil {
			if _, err := pcaptypes.ResolveReadTimeout(*option.ReadTimeoutMS); err != nil {
				return newStartupError("", "configure read timeout", err, "invalid capture read timeout")
			}
		}
		if _, err := option.IPv6Defrag.Resolve(); err != nil {
			return newStartupError("", "configure IPv6 reassembly", err, "invalid IPv6 reassembly configuration")
		}
		if option.ESPConfig != nil {
			if err := option.ESPConfig.Validate(); err != nil {
				return newStartupError("", "configure ESP normalization", err, "invalid ESP configuration")
			}
		}
	}
	return nil
}

func captureESPEnabled(config *OfflineESPConfig) bool {
	if config != nil {
		return config.Enabled
	}
	return ESPDecapEnabled()
}
