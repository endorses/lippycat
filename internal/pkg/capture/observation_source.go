package capture

import (
	"encoding/hex"
	"errors"
	"io"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// prepareObservationSources validates all source identities before any setup
// worker opens a handle. Its epoch describes this physical capture activation,
// independently of durable custody, delivery sessions, or analysis boundaries.
func prepareObservationSources(ifaces []pcaptypes.PcapInterface, nodeID string, random io.Reader) ([]observationscope.Scope, error) {
	if nodeID == "" {
		return nil, nil
	}
	if _, err := observationscope.New(observationscope.Facts{NodeID: nodeID}); err != nil {
		return nil, newStartupError("", "initialize observation scope", err, "invalid capture node identity")
	}
	facts := make([]observationscope.Facts, len(ifaces))
	for i, source := range ifaces {
		if source == nil || source.Name() == "" {
			return nil, newStartupError("", "initialize observation scope", errors.New("capture source identity is unavailable"))
		}
		facts[i].NodeID = nodeID
		if offline, ok := source.(interface{ IsOffline() bool }); ok && offline.IsOffline() {
			facts[i].InputFile = source.Name()
		} else {
			facts[i].InterfaceName = source.Name()
		}
		if _, err := observationscope.New(facts[i]); err != nil {
			return nil, newStartupError("", "initialize observation scope", err, "invalid capture source identity")
		}
	}
	var epoch [16]byte
	if _, err := io.ReadFull(random, epoch[:]); err != nil {
		return nil, newStartupError("", "initialize capture activation epoch", err)
	}
	epochID := hex.EncodeToString(epoch[:])
	scopes := make([]observationscope.Scope, len(ifaces))
	for i := range facts {
		facts[i].CaptureEpoch = epochID
		var err error
		scopes[i], err = observationscope.New(facts[i])
		if err != nil {
			return nil, newStartupError("", "initialize observation scope", err)
		}
	}
	return scopes, nil
}

// originalRecordScope adds only representable facts supplied by this record.
// The outer IP version precedes transformations. Existing reassembly may combine
// contributors; these facts identify the completing input frame, not all of them.
// A cooked-v2 header supplies its capture-host index even in a file. That fact
// is separate from the file reader's interface-description namespace.
func originalRecordScope(base observationscope.Scope, packet gopacket.Packet) observationscope.Scope {
	if !base.Available() || packet == nil {
		return base
	}
	if index := cookedInterfaceIndex(packet); index != 0 {
		base = base.WithInterfaceIndex(index)
	} else if base.InputFile() == "" {
		if index := CaptureInterfaceIndex(packet); index != 0 {
			base = base.WithInterfaceIndex(index)
		}
	}
	// Decoders can publish a network-layer object even when the capture is
	// truncated or its version nibble contradicts the chosen link decoder.
	// Record only a supplied version from a complete corresponding header.
	switch network := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if network.Version == 4 && network.IHL >= 5 && len(network.LayerContents()) >= int(network.IHL)*4 {
			base = base.WithOriginalIPv4()
		}
	case *layers.IPv6:
		if network.Version == 6 && len(network.LayerContents()) >= 40 {
			base = base.WithOriginalIPv6()
		}
	}
	return base
}
