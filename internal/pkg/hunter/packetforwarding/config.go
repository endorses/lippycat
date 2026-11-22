//go:build hunter || all

package packetforwarding

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

type Config struct {
	DeliveryProfile string      `mapstructure:"delivery_profile"`
	AckScope        string      `mapstructure:"ack_scope"`
	DestinationID   string      `mapstructure:"destination_id"`
	TrustedCert     string      `mapstructure:"trusted_cert"`
	Spool           SpoolConfig `mapstructure:"spool"`
}
type SpoolConfig struct {
	Directory        string                `mapstructure:"dir"`
	Protection       string                `mapstructure:"protection"`
	MaxBytes         uint64                `mapstructure:"max_bytes"`
	MaxRecordBytes   uint64                `mapstructure:"max_record_bytes"`
	MaxReadBytes     uint64                `mapstructure:"max_read_bytes"`
	MaxAge           time.Duration         `mapstructure:"max_age"`
	MaxRecords       int                   `mapstructure:"max_records"`
	MaxLossRanges    int                   `mapstructure:"max_loss_ranges"`
	ExhaustionPolicy string                `mapstructure:"exhaustion_policy"`
	Keys             securestore.KeyConfig `mapstructure:"keys"`
}

func (c Config) Normalize() (Config, error) {
	c.DeliveryProfile = strings.ReplaceAll(strings.ToLower(c.DeliveryProfile), "-", "_")
	if c.DeliveryProfile == "" {
		c.DeliveryProfile = "best_effort"
	}
	if c.DeliveryProfile != "best_effort" && c.DeliveryProfile != "reliable" {
		return Config{}, errors.New("packet delivery profile must be best_effort or reliable")
	}
	if c.DeliveryProfile == "best_effort" {
		if c.AckScope != "" || c.DestinationID != "" || c.TrustedCert != "" || c.Spool.Directory != "" || c.Spool.Protection != "" || c.Spool.hasResourceLimits() || c.Spool.ExhaustionPolicy != "" || c.Spool.hasKeys() {
			return Config{}, errors.New("raw receipt and spool settings require reliable packet delivery")
		}
		return c, nil
	}
	if c.AckScope == "" {
		c.AckScope = "receiver"
	}
	if c.AckScope != "receiver" && c.AckScope != "central" {
		return Config{}, errors.New("packet ack scope must be receiver or central")
	}
	if !validReceiptDestination(c.DestinationID) || !validPacketPath(c.TrustedCert) {
		return Config{}, errors.New("reliable packets require destination_id and a pinned trusted receipt certificate")
	}
	var err error
	c.Spool, err = c.Spool.NormalizeResources()
	if err != nil {
		return Config{}, err
	}
	if err := c.validateStorageReferences(); err != nil {
		return Config{}, err
	}
	c.Spool.Keys.Prior = append([]securestore.KeyRef(nil), c.Spool.Keys.Prior...)
	return c, nil
}

func (c SpoolConfig) hasKeys() bool {
	return c.Keys.Active.ID != "" || c.Keys.Active.File != "" || len(c.Keys.Prior) > 0 || c.Keys.LegacyID != ""
}

func validPacketPath(path string) bool {
	return path != "" && strings.IndexByte(path, 0) < 0
}

// Receipt authorities already have this shape requirement in LoadVerifier.
func validReceiptDestination(id string) bool {
	return validPacketSource(id) && !strings.ContainsFunc(id, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// Match the persistent spool's existing bounded source/destination identity.
func validPacketSource(id string) bool {
	return id != "" && len(id) <= 256 && utf8.ValidString(id) && strings.IndexByte(id, 0) < 0
}

func (c Config) validateStorageReferences() error {
	if !validPacketPath(c.Spool.Directory) || c.Spool.Protection == "" {
		return errors.New("reliable packets require explicit spool directory and protection")
	}
	if c.Spool.Protection != packetspool.Private && c.Spool.Protection != packetspool.Encrypted {
		return errors.New("packet spool protection must explicitly be private or encrypted")
	}
	if !validReceiptDestination(c.DestinationID) {
		return errors.New("packet spool requires a bounded destination identity")
	}
	if c.Spool.Protection == packetspool.Private {
		if c.Spool.hasKeys() {
			return errors.New("private packet storage forbids encryption keys")
		}
		return nil
	}
	if err := securestore.ValidateKeyConfig(c.Spool.Keys); err != nil {
		return fmt.Errorf("packet spool encryption references: %w", err)
	}
	return nil
}

func (c SpoolConfig) hasResourceLimits() bool {
	return c.MaxBytes != 0 || c.MaxRecordBytes != 0 || c.MaxReadBytes != 0 || c.MaxAge != 0 || c.MaxRecords != 0 || c.MaxLossRanges != 0
}

// NormalizeResources validates configured bounds without loading storage keys or
// receipt certificates. Full spool ownership validation remains in SpoolConfig.
func (c SpoolConfig) NormalizeResources() (SpoolConfig, error) {
	limits, err := (packetspool.Config{MaxBytes: c.MaxBytes, MaxRecordBytes: c.MaxRecordBytes, MaxReadBytes: c.MaxReadBytes, MaxAge: c.MaxAge, MaxRecords: c.MaxRecords, MaxLossRanges: c.MaxLossRanges, Policy: packetspool.ExhaustionPolicy(c.ExhaustionPolicy)}).ValidateResources()
	if err != nil {
		return SpoolConfig{}, fmt.Errorf("hunter.packets.spool: %w", err)
	}
	c.MaxBytes, c.MaxRecordBytes, c.MaxReadBytes = limits.MaxBytes, limits.MaxRecordBytes, limits.MaxReadBytes
	c.MaxAge, c.MaxRecords, c.MaxLossRanges = limits.MaxAge, limits.MaxRecords, limits.MaxLossRanges
	c.ExhaustionPolicy = string(limits.Policy)
	return c, nil
}

func (c Config) SpoolConfig(source string) (packetspool.Config, error) {
	// Direct callers get the same allocation-free preflight before key I/O.
	spool, resourceErr := c.Spool.NormalizeResources()
	if resourceErr != nil {
		return packetspool.Config{}, resourceErr
	}
	c.Spool = spool
	if !validPacketSource(source) {
		return packetspool.Config{}, errors.New("packet spool requires a bounded source identity")
	}
	if c.AckScope != packetspool.Receiver && c.AckScope != packetspool.Central {
		return packetspool.Config{}, errors.New("packet spool ack scope must be receiver or central")
	}
	if err := c.validateStorageReferences(); err != nil {
		return packetspool.Config{}, err
	}
	var keys *securestore.Keyring
	if c.Spool.Protection == packetspool.Encrypted {
		var err error
		keys, err = securestore.LoadKeyring(c.Spool.Keys)
		if err != nil {
			return packetspool.Config{}, err
		}
	}
	config, err := (packetspool.Config{Directory: c.Spool.Directory, SourceID: source, DestinationID: c.DestinationID, AckScope: c.AckScope, Protection: c.Spool.Protection, Keys: keys, MaxBytes: c.Spool.MaxBytes, MaxRecordBytes: c.Spool.MaxRecordBytes, MaxReadBytes: c.Spool.MaxReadBytes, MaxAge: c.Spool.MaxAge, MaxRecords: c.Spool.MaxRecords, MaxLossRanges: c.Spool.MaxLossRanges, Policy: packetspool.ExhaustionPolicy(c.Spool.ExhaustionPolicy)}).Validate()
	if err != nil {
		return packetspool.Config{}, fmt.Errorf("raw packet spool: %w", err)
	}
	return config, nil
}
