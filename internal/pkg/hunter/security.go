//go:build hunter || all

package hunter

import (
	"errors"
	"strings"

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
	return nil
}
