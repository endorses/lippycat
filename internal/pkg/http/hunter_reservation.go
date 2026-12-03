//go:build cli || hunter || tap || all

package http

import (
	"fmt"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// HunterFramingReservation preflights the logical control/parser envelope before
// native workers start. Copied SG bytes, retained originals, completed metadata
// and selection proofs have separate live reservations. This is bounded logical
// accounting, not Go allocator, stack, decoder or RSS accounting.
func HunterFramingReservation(c HTTPStreamFactoryConfig) (int, error) {
	if c.MaxHeaderBytes <= 0 || c.MaxBodySize < 0 {
		return 0, fmt.Errorf("invalid HTTP framing limits")
	}
	// Both readers may retain header scratch, a parsed header view, and field text
	// while the capture controller owns its independent aggregate envelope. Each
	// directional pump and buffered reader uses the existing 4096-byte scratch.
	total := DefaultMaxHeaderBytes + 2*(int(unsafe.Sizeof(HTTPStream{}))+int(unsafe.Sizeof(types.HTTPMetadata{}))+8192+108*8*int(unsafe.Sizeof(uintptr(0))))
	add := func(n, multiple int) bool {
		if n > (math.MaxInt-total)/multiple {
			return false
		}
		total += n * multiple
		return true
	}
	if !add(c.MaxHeaderBytes, 6) || c.CaptureBody && !add(c.MaxBodySize, 4) {
		return 0, fmt.Errorf("HTTP framing reservation overflow")
	}
	return total, nil
}

// HTTPHunterProcessorFixedReservation derives namespace workspace from existing
// scope representability, and native descriptors from configured shard bounds.
// It is a logical reservation within Buffer.MaxBytes, never an RSS target.
func HTTPHunterProcessorFixedReservation(cfg HTTPHunterProcessorConfig) uint64 {
	text := 5*observationscope.MaxIdentifierBytes + 2*observationscope.MaxEncapsulationBytes + 256
	scratch := uint64(text)*8 + 2*uint64(unsafe.Sizeof(observationscope.Facts{})) + 2*uint64(observationscope.MaxEncapsulationLayers)*uint64(unsafe.Sizeof(observationscope.Layer{})) + uint64(unsafe.Sizeof(hunterHTTPContext{}))
	shards := cfg.Reassembly.ShardCount
	if shards <= 0 {
		shards = 1
	}
	pages := cfg.Reassembly.MaxBufferedPagesTotal
	if pages <= 0 {
		pages = pipeline.DefaultReassemblyConfig().MaxBufferedPagesTotal
	}
	shards = min(shards, pages)
	base := scratch + uint64(unsafe.Sizeof(HTTPPacketProcessor{})+unsafe.Sizeof(HunterBufferStore{})+unsafe.Sizeof(hunterHTTPFactory{})+unsafe.Sizeof(httpStreamFactory{})+unsafe.Sizeof(pipeline.ReassemblyEngine{}))
	per := uint64(unsafe.Sizeof(capture.TCPAssembler{}) + unsafe.Sizeof(reassembly.Assembler{}) + unsafe.Sizeof(reassembly.StreamPool{}) + unsafe.Sizeof(uintptr(0)))
	if uint64(shards) > (math.MaxUint64-base)/per {
		return math.MaxUint64
	}
	base += uint64(shards) * per
	if uint64(len(cfg.Stream.ServerPorts)) > (math.MaxUint64-base)/32 {
		return math.MaxUint64
	}
	return base + uint64(len(cfg.Stream.ServerPorts))*32
}

// Validate is pure so commands reject impossible framing/retention combinations
// before capture, debug servers, storage, or parser workers are opened.
func (cfg HTTPHunterProcessorConfig) Validate() error {
	if cfg.FramingBytes <= 0 || cfg.Stream.MaxGoroutines <= 0 || cfg.Stream.MaxHeaderBytes <= 0 || cfg.Stream.MaxBodySize < 0 || cfg.Stream.CleanupInterval < 0 || cfg.Stream.CaptureBody && (cfg.Stream.MaxBodySize == 0 || cfg.Stream.MaxBodySize > cfg.Buffer.MaxBodySize) || cfg.Buffer.MaxBytes == 0 || cfg.Buffer.MaxPackets <= 0 || cfg.Buffer.MaxSessions <= 0 || cfg.Buffer.MaxContentBytes <= 0 || cfg.Buffer.MaxBodySize < 0 {
		return fmt.Errorf("invalid HTTP hunter processor configuration")
	}
	framing, err := HunterFramingReservation(cfg.Stream)
	if err != nil {
		return err
	}
	if cfg.FramingBytes < framing {
		return fmt.Errorf("HTTP framing reservation below configured parser requirement %d", framing)
	}
	fixed := HTTPHunterProcessorFixedReservation(cfg)
	if fixed > math.MaxUint64-uint64(cfg.FramingBytes) || cfg.Buffer.MaxBytes <= fixed+uint64(cfg.FramingBytes) {
		return fmt.Errorf("HTTP byte allowance must exceed fixed workspace and framing reservation %d", fixed+uint64(cfg.FramingBytes))
	}
	return nil
}
