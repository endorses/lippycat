package capture

// Clone detaches the optional typed scalar settings from the caller. Backend
// interfaces and callbacks retain their existing ownership contracts.
func (options CaptureOptions) Clone() CaptureOptions {
	if options.Promiscuous != nil {
		value := *options.Promiscuous
		options.Promiscuous = &value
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
