package eventanalysis

import (
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// SMTPMessageSelector borrows completed native metadata until MatchSMTPMessage
// returns. It must not retain the input or reenter the analysis runtime.
// Packet authorization and capture-policy fencing remain the caller's job.
type SMTPMessageSelector interface {
	MatchSMTPMessage(*types.EmailMetadata, events.FlowTuple) bool
}

type SMTPMessageSelectorFunc func(*types.EmailMetadata) bool

func (f SMTPMessageSelectorFunc) MatchSMTPMessage(metadata *types.EmailMetadata, _ events.FlowTuple) bool {
	return f != nil && f(metadata)
}

// SMTPConfig installs explicit plaintext server roles and completed-message
// selection. An empty Ports list disables SMTP application output (for dedicated
// POP3/IMAP packet capture). General TCP retention and connection limits still
// apply; transported Email projections cannot assert native completion.
type SMTPConfig struct {
	Ports       []uint16
	CaptureBody bool
	MaxBodySize int
	Selector    SMTPMessageSelector
}

func (c *SMTPConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.MaxBodySize < 0 || c.MaxBodySize > MaxReassembledApplicationBytes || c.CaptureBody && c.MaxBodySize == 0 {
		return fmt.Errorf("SMTP preview size must be from 0 through %d bytes (positive when body capture is enabled)", MaxReassembledApplicationBytes)
	}
	for _, port := range c.Ports {
		if port == 0 || port == 465 || port == 993 || port == 995 {
			return fmt.Errorf("SMTP analysis requires nonzero plaintext server ports")
		}
	}
	return nil
}

func normalizeSMTPConfig(input *SMTPConfig) (*SMTPConfig, error) {
	if err := input.Validate(); err != nil {
		return nil, err
	}
	if input == nil {
		return nil, nil
	}
	owned := *input
	owned.Ports = slices.Clone(input.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	return &owned, nil
}

func (r *Runtime) smtpServerPort(port uint16) bool {
	if r.cfg.SMTP == nil {
		return isSMTPPort(port)
	}
	return slices.Contains(r.cfg.SMTP.Ports, port)
}

func (r *Runtime) configuredSMTPFlow(flow gopacket.Flow) bool {
	return r.cfg.SMTP != nil && (r.smtpServerPort(flowPort(flow.Src())) || r.smtpServerPort(flowPort(flow.Dst())))
}

func (r *Runtime) selectCompletedSMTP(env events.Envelope, completed *types.EmailMetadata) bool {
	if r.cfg.SMTP == nil {
		return true
	}
	if completed == nil || env.Flow.Protocol != 6 || !r.smtpServerPort(env.Flow.SourcePort) && !r.smtpServerPort(env.Flow.DestinationPort) {
		return false
	}
	if r.cfg.SMTP.Selector == nil {
		return true
	}
	preview := *completed
	if !r.cfg.SMTP.CaptureBody {
		preview.BodyPreview = ""
	} else if len(preview.BodyPreview) > r.cfg.SMTP.MaxBodySize {
		limit := r.cfg.SMTP.MaxBodySize
		// Generic log previews may be longer than the selector's preview.
		// Preserve the same whole-character boundary as native mail capture.
		for limit > 0 && !utf8.RuneStart(preview.BodyPreview[limit]) {
			limit--
		}
		preview.BodyPreview = preview.BodyPreview[:limit]
	}
	preview.BodyTruncated = preview.BodyTruncated || preview.BodySize > len(preview.BodyPreview)
	return r.cfg.SMTP.Selector.MatchSMTPMessage(&preview, env.Flow)
}

func (r *Runtime) smtpPreviewSettings() (capture bool, limit int) {
	capture = r.cfg.IncludeEmailBodyPreview
	if capture {
		if r.cfg.Files.MaxFileSize <= 0 || r.cfg.Files.MaxFileSize > MaxReassembledApplicationBytes {
			limit = MaxReassembledApplicationBytes
		} else {
			limit = int(r.cfg.Files.MaxFileSize)
		}
		if r.cfg.EmailBodyPreviewMaxBytes > 0 {
			limit = r.cfg.EmailBodyPreviewMaxBytes
		}
		if limit <= 0 || limit > MaxReassembledApplicationBytes {
			limit = MaxReassembledApplicationBytes
		}
	}
	if profile := r.cfg.SMTP; profile != nil && profile.CaptureBody {
		capture = true
		limit = max(limit, profile.MaxBodySize)
	}
	return capture, limit
}
