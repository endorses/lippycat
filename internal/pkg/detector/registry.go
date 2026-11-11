package detector

import (
	"fmt"
	"sync"

	"github.com/spf13/viper"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/application"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/link"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/network"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/vpn"
)

var (
	// defaultDetector is the global detector instance
	defaultDetector *Detector
	defaultMu       sync.RWMutex
)

// CheckDefaultLimits validates a startup snapshot without creating detection
// state. The initializing factory repeats this check under its publication lock.
func CheckDefaultLimits(limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if d := GetDefaultIfInitialized(); d != nil && d.Limits() != limits {
		return fmt.Errorf("detector limits differ from the initialized shared detector")
	}
	return nil
}

// InitDefault initializes the default detector with all signatures
func InitDefault() *Detector {
	d, err := InitDefaultChecked()
	if err != nil {
		panic(err)
	}
	return d
}

// InitDefaultChecked refuses to reuse a shared detector with different limits.
// Configuration must be resolved before any capture or detection owner starts.
func InitDefaultChecked() (*Detector, error) {
	limits, err := ResolveLimits(viper.GetViper())
	if err != nil {
		return nil, err
	}
	return InitDefaultWithConfig(limits)
}

// InitDefaultWithConfig publishes an explicitly configured shared detector or
// refuses a mismatch. It never rereads process-wide configuration.
func InitDefaultWithConfig(limits Limits) (*Detector, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultDetector != nil {
		if defaultDetector.limits != limits {
			return nil, fmt.Errorf("detector limits differ from the initialized shared detector")
		}
		return defaultDetector, nil
	}
	d, err := NewWithDefaultSignaturesConfig(limits)
	if err != nil {
		return nil, err
	}
	defaultDetector = d
	return d, nil
}

// NewWithDefaultSignatures creates an independently owned detector using only
// established defaults, without consulting process-wide configuration.
func NewWithDefaultSignatures() *Detector {
	d, err := NewWithDefaultSignaturesConfig(DefaultLimits())
	if err != nil {
		panic(err)
	}
	return d
}

func NewWithDefaultSignaturesConfig(limits Limits) (*Detector, error) {
	return NewWithDefaultSignaturesClock(limits, observationclock.NewLive(nil))
}

// NewWithDefaultSignaturesClock owns detector state on the supplied retention timeline.
func NewWithDefaultSignaturesClock(limits Limits, clock *observationclock.Clock) (*Detector, error) {
	d, err := NewWithConfigAndClock(limits, clock)
	if err != nil {
		return nil, err
	}
	return registerDefaultSignatures(d), nil
}

// NewReplayWithDefaultSignatures owns independent replay retention state. It
// never samples wall time or initializes/reconfigures the shared live detector.
func NewReplayWithDefaultSignatures() *Detector {
	d, err := NewReplayWithDefaultSignaturesConfig(DefaultLimits())
	if err != nil {
		panic(err)
	}
	return d
}

func NewReplayWithDefaultSignaturesConfig(limits Limits) (*Detector, error) {
	d, err := NewWithConfigAndClock(limits, observationclock.NewReplay())
	if err != nil {
		return nil, err
	}
	return registerDefaultSignatures(d), nil
}

func registerDefaultSignatures(d *Detector) *Detector {

	// Register VoIP signatures
	sip, err := voip.NewSIPSignatureWithLimit(d.limits.MaxSIPIPPairs)
	if err != nil {
		panic(err)
	}
	if d.shared != nil {
		sip.SetEntryBudget(d.shared.pairs)
	}
	d.RegisterSignature(sip)                    // Priority 150
	d.RegisterSignature(voip.NewRTPSignature()) // Priority 140

	// Register VPN/Tunneling signatures
	d.RegisterSignature(vpn.NewOpenVPNSignature())   // Priority 100
	d.RegisterSignature(vpn.NewWireGuardSignature()) // Priority 100
	d.RegisterSignature(vpn.NewL2TPSignature())      // Priority 100
	d.RegisterSignature(vpn.NewPPTPSignature())      // Priority 100
	d.RegisterSignature(vpn.NewIKEv2Signature())     // Priority 100

	// Register application signatures (in priority order)
	d.RegisterSignature(application.NewGRPCSignature())       // Priority 130
	d.RegisterSignature(application.NewDNSSignature())        // Priority 120
	d.RegisterSignature(application.NewQUICSignature())       // Priority 115
	d.RegisterSignature(application.NewDHCPSignature())       // Priority 110
	d.RegisterSignature(application.NewNTPSignature())        // Priority 105
	d.RegisterSignature(application.NewSSHSignature())        // Priority 100
	d.RegisterSignature(application.NewSNMPSignature())       // Priority 100
	d.RegisterSignature(application.NewPOP3Signature())       // Priority 95
	d.RegisterSignature(application.NewIMAPSignature())       // Priority 95
	d.RegisterSignature(application.NewFTPSignature())        // Priority 95
	d.RegisterSignature(application.NewSMTPSignature())       // Priority 95
	d.RegisterSignature(application.NewWebSocketSignature())  // Priority 90
	d.RegisterSignature(application.NewMySQLSignature())      // Priority 90
	d.RegisterSignature(application.NewPostgreSQLSignature()) // Priority 90
	d.RegisterSignature(application.NewMongoDBSignature())    // Priority 90
	d.RegisterSignature(application.NewRedisSignature())      // Priority 90
	d.RegisterSignature(application.NewTLSSignature())        // Priority 110
	d.RegisterSignature(application.NewTelnetSignature())     // Priority 85
	d.RegisterSignature(application.NewHTTPSignature())       // Priority 80

	// Register network-layer signatures
	d.RegisterSignature(network.NewICMPSignature()) // Priority 90

	// Register link-layer signatures
	d.RegisterSignature(link.NewARPSignature()) // Priority 95
	return d
}

// GetDefault returns the default detector instance
func GetDefault() *Detector {
	if d := GetDefaultIfInitialized(); d != nil {
		return d
	}
	return InitDefault()
}

// GetDefaultIfInitialized returns the existing default detector, or nil if
// detection has never initialized it. Observability callers must use this
// accessor to avoid creating detector state and cleanup goroutines. The lock
// synchronizes reads with initialization and prevents partial publication.
func GetDefaultIfInitialized() *Detector {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultDetector
}
