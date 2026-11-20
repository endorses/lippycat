//go:build hunter || all

package hunter

import (
	"errors"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
)

// ValidateSecurityConfig checks transport configuration before capture, durable
// policy, media state, packet spools, or protocol setup can acquire resources.
func ValidateSecurityConfig(config Config) error {
	if err := connection.ValidateSecurityConfig(connection.Config{
		APIKey: config.APIKey, TLSEnabled: config.TLSEnabled,
		TLSCAFile: config.TLSCAFile, TLSCertFile: config.TLSCertFile,
		TLSKeyFile: config.TLSKeyFile, TLSSkipVerify: config.TLSSkipVerify,
		TLSServerNameOverride: config.TLSServerNameOverride,
	}); err != nil {
		return err
	}
	if strings.ReplaceAll(strings.ToLower(config.Packets.DeliveryProfile), "-", "_") == "reliable" &&
		(!config.TLSEnabled || config.TLSSkipVerify || config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return errors.New("reliable raw packets require verified mutual TLS")
	}
	if config.ForwardMode == "events" {
		switch config.EventDeliveryProfile {
		case "", "reliable", "memory_only":
		default:
			return errors.New("invalid event delivery profile: must be reliable or memory_only")
		}
		if config.EventDeliveryProfile != "memory_only" && config.EventDestination == (eventdest.Binding{}) {
			return errors.New("reliable events require an explicit logical destination and pinned receiver certificate")
		}
	}
	if config.EventDestination != (eventdest.Binding{}) {
		if err := config.EventDestination.Validate(); err != nil {
			return err
		}
		if config.ForwardMode != "events" {
			return errors.New("event destination binding requires event forwarding mode")
		}
		if config.EventFallbackToPackets {
			return errors.New("authenticated event destination does not support packet fallback")
		}
		if !config.TLSEnabled || config.TLSSkipVerify || config.TLSCertFile == "" || config.TLSKeyFile == "" {
			return errors.New("authenticated event destinations require verified mutual TLS")
		}
	}
	if err := config.EventDestinationAccess.Validate(); err != nil {
		return err
	}
	if err := config.PacketDestinationAccess.Validate(); err != nil {
		return err
	}
	if config.PacketDestinationAccess.Explicit && (strings.ReplaceAll(strings.ToLower(config.Packets.DeliveryProfile), "-", "_") != "reliable" || config.ForwardMode != "" && config.ForwardMode != "packets" || config.EventFallbackToPackets || config.Packets.Spool.Directory == "" || config.ProcessorAddr == "" && len(config.Processors) == 0) {
		return errors.New("explicit packet destination access requires reliable packet forwarding to a configured processor with a persistent spool directory")
	}
	if config.EventDestinationAccess.Explicit && (config.ForwardMode != "events" || config.EventDestination == (eventdest.Binding{}) || config.EventSpoolDir == "" || config.ProcessorAddr == "" && len(config.Processors) == 0) {
		return errors.New("explicit event destination access requires bound event forwarding to a configured processor with a persistent spool directory")
	}
	return nil
}
