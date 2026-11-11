package voip

import "github.com/endorses/lippycat/internal/pkg/sipretention"

// WithSIPRetention establishes one owner before capture composition partitions
// domains or creates replacement stream generations. Config copies share it.
func WithSIPRetention(config Config) Config {
	if config.SIPRetainedPayloadBytes == 0 {
		config.SIPRetainedPayloadBytes = sipretention.DefaultPayloadBytes
	}
	if config.SIPRetainedMetadataBytes == 0 {
		config.SIPRetainedMetadataBytes = sipretention.DefaultMetadataBytes
	}
	if config.SIPRetention == nil {
		config.SIPRetention = sipretention.New(config.SIPRetainedPayloadBytes, config.SIPRetainedMetadataBytes)
	}
	return config
}
