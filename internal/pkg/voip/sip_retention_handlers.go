package voip

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// SetSIPRetention binds a local handler before capture begins.
func (h *LocalFileHandler) SetSIPRetention(owner *sipretention.Owner) error {
	if owner == nil {
		return fmt.Errorf("SIP retention owner is required")
	}
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	if h.buffer != nil {
		if err := h.buffer.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	h.sipRetention = owner
	return nil
}
func (h *LocalFileHandler) SetSIPRetentionErrorHandler(callback func(error)) error {
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}
	if h.buffer != nil {
		if err := h.buffer.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}
	h.onSIPRetentionError = callback
	return nil
}
