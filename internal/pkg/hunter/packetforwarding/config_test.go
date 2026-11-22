//go:build hunter || all

package packetforwarding

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func resourceTestConfig() Config {
	return Config{DeliveryProfile: "reliable", DestinationID: "receiver", TrustedCert: "/not-read/receipt.pem", Spool: SpoolConfig{Directory: "/not-opened/raw", Protection: "encrypted", Keys: securestore.KeyConfig{Active: securestore.KeyRef{ID: "active", File: "/not-read/key"}}}}
}
func TestNormalizePacketResourcesIsPureAndPreservesDefaults(t *testing.T) {
	config, err := resourceTestConfig().Normalize()
	require.NoError(t, err)
	require.Equal(t, uint64(4<<20), config.Spool.MaxRecordBytes)
	require.Equal(t, uint64(16<<20), config.Spool.MaxReadBytes)
	require.Equal(t, 4096, config.Spool.MaxRecords)
	require.Equal(t, 4096, config.Spool.MaxLossRanges)
	require.Zero(t, config.Spool.MaxBytes)
	require.Zero(t, config.Spool.MaxAge)
	// Neither the receipt nor the valid unopened encryption key reference is read.
	config.Spool.MaxBytes = math.MaxUint64
	config.Spool.MaxAge = time.Duration(math.MaxInt64)
	again, err := config.Normalize()
	require.NoError(t, err)
	require.Equal(t, config, again)
}
func TestNormalizePacketResourcesRejectsExistingBounds(t *testing.T) {
	for _, change := range []func(*SpoolConfig){
		func(c *SpoolConfig) { c.MaxRecordBytes = 32<<20 + 1 }, func(c *SpoolConfig) { c.MaxReadBytes = 128<<20 + 1 },
		func(c *SpoolConfig) { c.MaxReadBytes = 1 }, func(c *SpoolConfig) { c.MaxRecords = -1 }, func(c *SpoolConfig) { c.MaxRecords = 65537 },
		func(c *SpoolConfig) { c.MaxLossRanges = -1 }, func(c *SpoolConfig) { c.MaxLossRanges = 65537 }, func(c *SpoolConfig) { c.MaxAge = -1 },
	} {
		config := resourceTestConfig()
		change(&config.Spool)
		_, err := config.Normalize()
		require.ErrorContains(t, err, "hunter.packets.spool")
	}
}
func TestNormalizeBestEffortRejectsTypedResourceControls(t *testing.T) {
	for _, config := range []SpoolConfig{{MaxBytes: 1}, {MaxRecordBytes: 1}, {MaxReadBytes: 1}, {MaxAge: 1}, {MaxRecords: 1}, {MaxLossRanges: 1}} {
		_, err := (Config{Spool: config}).Normalize()
		require.ErrorContains(t, err, "require reliable")
	}
	_, err := (Config{}).Normalize()
	require.NoError(t, err)
}

func TestSpoolConfigRejectsResourcesBeforeKeyLoading(t *testing.T) {
	config := resourceTestConfig()
	config.Spool.MaxReadBytes = 1
	_, err := config.SpoolConfig("edge")
	require.ErrorContains(t, err, "retrieval byte bound")
	require.NotContains(t, err.Error(), "key")
}
