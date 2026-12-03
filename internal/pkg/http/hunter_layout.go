//go:build cli || hunter || tap || all

package http

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
)

// These native descriptors are shared with configuration inspection so the
// fixed reservation always measures their actual layout on the target architecture.

// HunterBufferConfig contains explicit existing runtime limits. There are no
// implicit resource defaults. Content bounds each session's graph/proof state;
// MaxBytes also covers raw originals and their capture metadata across sessions.
type HunterBufferConfig struct {
	MaxBytes                                              uint64
	MaxPackets, MaxSessions, MaxContentBytes, MaxBodySize int
}
type HunterSessionKey struct {
	Scope            observationscope.Scope
	Prefix           observationscope.Scope
	Flow             string
	PolicyGeneration uint64
}

type HunterBufferStats struct {
	RetainedBytes, RetainedRawBytes, RetainedMetadataBytes     uint64
	RetainedPackets, ActiveSessions, LeasedPackets, Admissions int
	AbortedSessions, DroppedPackets                            uint64
}
type HunterBufferStore struct {
	mu                   sync.Mutex
	cfg                  HunterBufferConfig
	provider             HTTPSelectionProvider
	sessions             *HunterBufferSession
	stats                HunterBufferStats
	closed               bool
	next                 uint64
	ordered              bool
	orderHead, orderTail *hunterOriginal
}

// HTTPHunterProcessorConfig supplies the existing capture, stream and reassembly
// limits. FramingBytes is an explicit logical reservation for the native control,
// parser and worker metadata, excluding copied SG bytes charged as they arrive.
// It is not a measurement or promise of physical Go heap use.
type HTTPHunterProcessorConfig struct {
	Buffer       HunterBufferConfig
	Stream       HTTPStreamFactoryConfig
	Reassembly   pipeline.ReassemblyConfig
	FramingBytes int
}

// HTTPLossReporter receives capture/reconstruction failures, excluding ordinary
// completed local-predicate nonmatches.
type HTTPLossReporter interface{ RecordHTTPLoss(string, uint64) }

type HTTPPacketProcessor struct {
	ingress                                  sync.Mutex
	publicationMu                            sync.Mutex
	publicationRunning, publicationRequested bool
	publicationDone                          chan struct{}
	finitePublication                        atomic.Bool
	closed                                   bool
	fixed                                    uint64
	final                                    time.Time
	finalKnown                               bool
	clockSet, offline                        bool
	highWaterKnown                           bool
	highWater                                time.Time
	idleTimeout                              time.Duration
	engine                                   *pipeline.ReassemblyEngine
	factory                                  *hunterHTTPFactory
	store                                    *HunterBufferStore
	ctx                                      context.Context
	cancel                                   context.CancelFunc
	workers                                  sync.WaitGroup
	closeOnce                                sync.Once
	finishOnce                               sync.Once
	filterMu                                 sync.RWMutex
	filter                                   *ContentFilter
	localGeneration                          uint64
	loss                                     HTTPLossReporter
	processed, forwarded, lost               atomic.Uint64
}

// This projection is embedded in its accounted context; no borrowed box or
// ancillary array survives input admission.
type hunterHTTPContextFlags controlFlags

type hunterHTTPContext struct {
	captureInfo     gopacket.CaptureInfo
	flags           hunterHTTPContextFlags
	ancillary       [2]any
	replay          bool
	retentionTime   time.Time
	retentionKnown  bool
	physicalKnown   bool
	physicalScope   observationscope.Scope
	namespace       string
	info            capture.PacketInfo
	key             HunterSessionKey
	localGeneration uint64
	filter          *ContentFilter
	owner           *hunterHTTPConnection
}

type hunterHTTPFactory struct {
	processor    *HTTPPacketProcessor
	native       HTTPStreamFactory
	framingBytes int
}
