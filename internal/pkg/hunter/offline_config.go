//go:build hunter || all

package hunter

import (
	"errors"
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// Validate finite source selection before constructing stores or live backends.
// Header/link-specific BPF preflight belongs to the owned capture activation.
func normalizeOfflineHunterConfig(config Config) (Config, error) {
	return normalizeOfflineHunterConfigWithInspection(config, true)
}

func normalizeOfflineHunterConfigWithInspection(config Config, inspect bool) (Config, error) {
	if len(config.OfflineFiles) > 0 && config.OfflineReaderLimits == nil {
		limits := capture.DefaultOfflineReaderLimits()
		config.OfflineReaderLimits = &limits
	}
	if config.OfflineReaderLimits != nil {
		if len(config.OfflineFiles) == 0 {
			return Config{}, errors.New("offline reader limits require offline files")
		}
		limits, err := config.OfflineReaderLimits.Resolve()
		if err != nil {
			return Config{}, fmt.Errorf("offline reader limits: %w", err)
		}
		config.OfflineReaderLimits = &limits
	}
	if config.OfflinePasses != nil {
		if *config.OfflinePasses == 0 || len(config.OfflineFiles) == 0 {
			return Config{}, errors.New("finite pass count requires offline files and a positive count")
		}
		count := *config.OfflinePasses
		config.OfflinePasses = &count
	}
	if config.OfflinePace && len(config.OfflineFiles) == 0 {
		return Config{}, errors.New("timestamp pacing requires offline files")
	}
	config.OfflineFiles = append([]string(nil), config.OfflineFiles...)
	if len(config.OfflineFiles) == 0 {
		return config, ValidateOfflinePacketDelivery(config)
	}
	if len(config.Interfaces) != 0 || config.CaptureInterfaces != nil {
		return Config{}, errors.New("offline files conflict with live capture sources")
	}
	if config.Snaplen != 0 || config.Promiscuous != nil || config.KernelBufferBytes != nil || config.MediaAdmission != nil {
		return Config{}, errors.New("offline files do not support live capture options")
	}
	maxFiles, err := capture.OfflineSourceArgumentLimit(config.OfflineReaderLimits)
	if err != nil {
		return Config{}, err
	}
	if uint64(len(config.OfflineFiles)) > uint64(maxFiles) {
		return Config{}, fmt.Errorf("offline capture supports at most %d sources", maxFiles)
	}
	if config.EventFallbackToPackets {
		return Config{}, errors.New("finite hunter input does not support event fallback")
	}
	switch config.ForwardMode {
	case "events":
		if config.EventDeliveryProfile == "" {
			config.EventDeliveryProfile = "reliable"
		}
		if config.EventDeliveryProfile != "reliable" && config.EventDeliveryProfile != "memory_only" {
			return Config{}, errors.New("finite event delivery profile must be reliable or memory_only")
		}
	case "", "packets":
		packets, err := config.Packets.Normalize()
		if err != nil {
			return Config{}, fmt.Errorf("finite packet delivery configuration: %w", err)
		}
		config.Packets = packets
	default:
		return Config{}, errors.New("finite hunter input requires packet or event mode")
	}
	if err := ValidateOfflinePacketDelivery(config); err != nil {
		return Config{}, err
	}
	for _, path := range config.OfflineFiles {
		if path == "" {
			return Config{}, errors.New("offline source path is empty")
		}
	}
	if inspect {
		if err := validateOfflineHunterFiles(config.OfflineFiles); err != nil {
			return Config{}, err
		}
	}

	return config, nil
}

// ValidateOfflinePacketDelivery checks the resolved transport before the
// command starts a debug listener or the hunter opens its capture resources.
func ValidateOfflinePacketDelivery(config Config) error {
	if config.PreserveTCPOriginals || config.PreserveFragmentedTCPOriginals {
		if !config.VoIPMode || config.ForwardMode != "" && config.ForwardMode != "packets" || config.EventFallbackToPackets {
			return errors.New("preserve-tcp-originals requires hunt voip packet forwarding")
		}
		profile, err := hunterconfig.NormalizePacketDeliveryProfile(config.Packets.DeliveryProfile)
		if err != nil {
			return err
		}
		if config.PreserveFragmentedTCPOriginals && profile == "reliable" && len(config.OfflineFiles) == 0 {
			return errors.New("preserve-fragmented-tcp-originals requires file replay with reliable packet delivery")
		}
		if config.PreserveFragmentOriginals {
			return errors.New("preserve-tcp-originals conflicts with preserve-fragment-originals")
		}
		if !config.supportsPhysicalCustodyAuthority() {
			return errors.New("preserve-tcp-originals requires ordinary local media selection")
		}
		if !config.TLSEnabled || config.TLSSkipVerify || config.TLSCertFile == "" || config.TLSKeyFile == "" {
			return errors.New("preserve-tcp-originals requires verified mutual TLS")
		}
		if config.preservesLiveTCPOriginals() && config.DiskBufferEnabled {
			return errors.New("live TCP SIP originals do not support legacy disk overflow")
		}
		if config.DiskBufferEnabled {
			return hunterconfig.CheckPacketDiskOverflow(profile, true)
		}
		return nil
	}
	if config.PreserveFragmentOriginals {
		if !config.VoIPMode || config.ForwardMode != "" && config.ForwardMode != "packets" {
			return errors.New("preserve-fragment-originals requires hunt voip packet forwarding")
		}
		if config.FilterPolicy.Owner == "li" || config.LearnedRuntime != nil || len(config.LearnedAdapters) != 0 {
			return errors.New("preserve-fragment-originals does not support learned or LI capture authority")
		}
		if config.preservesLiveFragmentOriginals() {
			profile, err := hunterconfig.NormalizePacketDeliveryProfile(config.Packets.DeliveryProfile)
			if err != nil {
				return err
			}
			if profile == "reliable" {
				if !config.supportsPhysicalCustodyAuthority() {
					return errors.New("reliable live fragment originals do not support learned or LI capture authority")
				}
				if config.EventFallbackToPackets {
					return errors.New("reliable raw packets require packet mode without event fallback")
				}
			}
			if config.DiskBufferEnabled {
				if err := hunterconfig.CheckPacketDiskOverflow(profile, false); err != nil {
					return err
				}
				return errors.New("live best-effort fragment originals require memory-only forwarding")
			}
			if !config.TLSEnabled || config.TLSSkipVerify || config.TLSCertFile == "" || config.TLSKeyFile == "" {
				return errors.New("live fragment originals require verified mutual TLS")
			}
		}
	}
	if len(config.OfflineFiles) == 0 || config.ForwardMode == "events" || config.Packets.DeliveryProfile != "best_effort" {
		return nil
	}
	if !config.TLSEnabled || config.TLSSkipVerify || config.TLSCertFile == "" || config.TLSKeyFile == "" {
		return errors.New("best-effort file replay requires verified mutual TLS")
	}
	if config.DiskBufferEnabled {
		if err := hunterconfig.CheckPacketDiskOverflow(config.Packets.DeliveryProfile, true); err != nil {
			return err
		}
	}
	if config.LearnedRuntime != nil || len(config.LearnedAdapters) != 0 {
		return errors.New("best-effort file replay does not negotiate learned packet evidence")
	}
	return nil
}

func (config Config) preservesLiveFragmentOriginals() bool {
	return config.PreserveFragmentOriginals && len(config.OfflineFiles) == 0
}

func (config Config) preservesLiveTCPOriginals() bool {
	return (config.PreserveTCPOriginals || config.PreserveFragmentedTCPOriginals) && len(config.OfflineFiles) == 0
}

func (config Config) supportsPhysicalCustodyAuthority() bool {
	return config.FilterPolicy.Owner != "li" && config.LearnedRuntime == nil && len(config.LearnedAdapters) == 0 && !config.MediaRules.Enabled && config.VoIPMediaPolicy != string(voip.MediaProcessor)
}

// IsOfflineCapture reports the immutable source mode selected at construction.
func (h *Hunter) IsOfflineCapture() bool { return len(h.config.OfflineFiles) != 0 }

func validateOfflineHunterFiles(files []string) error {
	for _, path := range files {
		if path == "" {
			return errors.New("offline source path is empty")
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect offline source: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("offline source must be a regular file")
		}
	}
	return nil
}
