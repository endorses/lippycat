//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// Blocked custody must age out under its configured retention policy even when
// no endpoint accepts a stream. The run owner joins this worker before closing
// the spool; neither a new packet nor an authentication result drives expiry.
func (h *Hunter) startPacketDestinationMaintenance() func() {
	if h.packetSpool == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if ctx.Err() != nil {
				return
			}
			if err := h.maintainPacketDestination(); err != nil {
				h.failTerminal(fmt.Errorf("maintain blocked hunter packet custody: %w", err))
				return
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (h *Hunter) maintainPacketDestination() error {
	status := h.packetSpool.Status()
	if status.DurabilityUncertain {
		return packetspool.ErrUncertain
	}
	if status.Closed {
		return packetspool.ErrClosed
	}
	if status.DestinationAccess.Mode != destinationaccess.Blocked && !status.DestinationAccessPending {
		return nil
	}
	err := h.packetSpool.MaintainRetention()
	if packetDestinationCleanupOnly(err) {
		// Exact loss publication succeeded. Retain the cleanup fault and retry
		// physical removal on a later tick rather than abandoning retention.
		logger.Warn("Blocked hunter packet custody cleanup pending", "error", err)
		return nil
	}
	return err
}

func packetDestinationCleanupOnly(err error) bool {
	if err == nil || errors.Is(err, packetspool.ErrUncertain) {
		return false
	}
	if committed, ok := err.(*securestore.CommitError); ok {
		return committed.Outcome == securestore.Committed && committed.Op == "packet spool cleanup" && errors.Is(err, packetspool.ErrCleanup)
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !packetDestinationCleanupOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return packetDestinationCleanupOnly(wrapped.Unwrap())
	}
	return false
}
