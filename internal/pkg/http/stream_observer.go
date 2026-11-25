//go:build cli || hunter || tap || all

package http

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// HTTPStreamObserver attaches original-packet ownership to the shared native
// framer. Capture callbacks run synchronously before readers see the bytes;
// message callbacks may run concurrently on opposite directional workers.
// Implementations must serialize their own state and must not retain sg.
// Offsets start at zero for the first delivered byte of each native direction.
// A completed range includes the entire message framing, body and trailers.
// Observer faults and directional stops are idempotent fences, never resyncs.
type HTTPStreamObserver interface {
	ObserveHTTPStream(reassembly.ScatterGather, reassembly.AssemblerContext) error
	CompleteHTTPMessage(reassembly.TCPFlowDirection, int64, int64, *types.HTTPMetadata)
	StopHTTPDirection(reassembly.TCPFlowDirection, int64)
	FailHTTPStream()
	// EndHTTPStream runs once after both the source and its workers have ended.
	// Shutdown also joins workers before invoking it, including without native EOF.
	EndHTTPStream()
}

// HTTPStreamObserverContext supplies a connection's capture-lifetime owner.
// The factory reads it only at connection creation, never from later packets.
type HTTPStreamObserverContext interface {
	HTTPStreamObserver() HTTPStreamObserver
}

// HTTPReaderRetentionProvider supplies independent directional reader claims
// from the observer's existing aggregate allowance. Each claim includes copied
// chunks and their comparison descriptors until the last reader/pump reference
// ends. A nil claim refuses admission; observers without this interface retain
// the legacy reader behavior.
type HTTPReaderRetentionProvider interface {
	NewHTTPReaderRetention(reassembly.TCPFlowDirection) capture.TCPReaderRetention
}

// HTTPRetainedOverlapObserver compares wire bytes whose original remains owned
// after native parser handoff. It must not create retransmission history for
// released originals. A nonzero difference fences the whole interpretation.
type HTTPRetainedOverlapObserver interface {
	CompareHTTPRetainedOverlap(reassembly.TCPFlowDirection, reassembly.Sequence, []byte) int
}

// HTTPMessageReleaseObserver receives a checkpoint after native parser custody
// has released the completed message. It may then retire copied-byte budget;
// CompleteHTTPMessage runs earlier, while raw interpretation is still pinned.
type HTTPMessageReleaseObserver interface {
	ReleaseHTTPMessage(reassembly.TCPFlowDirection, int64)
}
