//go:build tap || all

package voip

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

func (h *TapTCPHandler) SetSIPRetention(owner *sipretention.Owner) error {
	if owner == nil {
		return fmt.Errorf("SIP retention owner is required")
	}
	if h.flow != nil {
		if err := h.flow.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	h.sipRetention = owner
	return nil
}
func (h *TapTCPHandler) SetSIPRetentionErrorHandler(callback func(error)) error {
	if h.flow != nil {
		if err := h.flow.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}
	h.onSIPRetentionError = callback
	return nil
}
