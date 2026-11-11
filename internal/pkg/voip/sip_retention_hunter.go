//go:build hunter || all

package voip

import "github.com/endorses/lippycat/internal/pkg/sipretention"

func (h *HunterForwardHandler) SetSIPRetention(owner *sipretention.Owner) error {
	if h.capturePolicy != nil && h.capturePolicy.sms != nil {
		if err := h.capturePolicy.sms.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	if h.bufferMgr != nil {
		if err := h.bufferMgr.SetSIPRetention(owner); err != nil {
			return err
		}
	}

	if err := h.orchestrator.SetSIPRetention(owner); err != nil {
		return err
	}
	h.sipRetention = owner
	return nil
}
func (h *HunterForwardHandler) SetSIPRetentionErrorHandler(callback func(error)) error {
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}
	if h.bufferMgr != nil {
		if err := h.bufferMgr.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}

	if err := h.orchestrator.SetSIPRetentionErrorHandler(callback); err != nil {
		return err
	}
	h.onSIPRetentionError = callback
	return nil
}
func (h *UDPPacketHandler) SetSIPRetention(owner *sipretention.Owner) error {
	if h.capturePolicy != nil && h.capturePolicy.sms != nil {
		if err := h.capturePolicy.sms.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetention(owner); err != nil {
			return err
		}
	}
	if h.bufferMgr != nil {
		if err := h.bufferMgr.SetSIPRetention(owner); err != nil {
			return err
		}
	}

	if err := h.orchestrator.SetSIPRetention(owner); err != nil {
		return err
	}
	h.sipRetention = owner
	return nil
}
func (h *UDPPacketHandler) SetSIPRetentionErrorHandler(callback func(error)) error {
	if h.tracker != nil {
		if err := h.tracker.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}
	if h.bufferMgr != nil {
		if err := h.bufferMgr.SetSIPRetentionErrorHandler(callback); err != nil {
			return err
		}
	}

	if err := h.orchestrator.SetSIPRetentionErrorHandler(callback); err != nil {
		return err
	}
	h.onSIPRetentionError = callback
	return nil
}
func (p *VoIPPacketProcessor) SetSIPRetention(owner *sipretention.Owner) error {
	if err := p.udpHandler.SetSIPRetention(owner); err != nil {
		return err
	}
	if p.tcpHandler != nil {
		return p.tcpHandler.SetSIPRetention(owner)
	}
	return nil
}
func (p *VoIPPacketProcessor) SetSIPRetentionErrorHandler(callback func(error)) error {
	if err := p.udpHandler.SetSIPRetentionErrorHandler(callback); err != nil {
		return err
	}
	if p.tcpHandler != nil {
		return p.tcpHandler.SetSIPRetentionErrorHandler(callback)
	}
	return nil
}
