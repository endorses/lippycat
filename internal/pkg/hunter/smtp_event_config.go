//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

// SMTPEventConfig installs completed SMTP message selection using the existing shared
// analysis retention, connection admission and expiry limits.
type SMTPEventConfig struct {
	Ports       []uint16
	CaptureBody bool
	MaxBodySize int
	Content     email.ContentFilterConfig
}

func (c *SMTPEventConfig) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Ports) == 0 {
		return fmt.Errorf("SMTP event ports must not be empty")
	}
	if len(c.Content.MailboxPatterns) != 0 || len(c.Content.CommandPatterns) != 0 {
		return fmt.Errorf("mailbox and command filters require IMAP")
	}
	if err := c.Content.Validate(); err != nil {
		return err
	}
	return c.parserConfig(nil).Validate()
}

func normalizeSMTPEventConfig(config Config) (Config, error) {
	if config.SMTPEvents == nil {
		return config, nil
	}
	if config.ForwardMode != "events" || config.HTTPEvents != nil || config.TLSEvents != nil || config.DNSEvents != nil || config.HTTPPacketProcessorFactory != nil || config.VoIPMode || config.EventFallbackToPackets {
		return config, fmt.Errorf("SMTP event selection requires exclusive event forwarding mode")
	}
	owned := *config.SMTPEvents
	if err := owned.Validate(); err != nil {
		return config, err
	}
	owned.Ports = slices.Clone(owned.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	owned.Content.SenderPatterns = slices.Clone(owned.Content.SenderPatterns)
	owned.Content.RecipientPatterns = slices.Clone(owned.Content.RecipientPatterns)
	owned.Content.AddressPatterns = slices.Clone(owned.Content.AddressPatterns)
	owned.Content.SubjectPatterns = slices.Clone(owned.Content.SubjectPatterns)
	owned.Content.Keywords = slices.Clone(owned.Content.Keywords)
	config.SMTPEvents = &owned
	return config, nil
}

func (c *SMTPEventConfig) parserConfig(selector eventanalysis.SMTPMessageSelector) *eventanalysis.SMTPConfig {
	return &eventanalysis.SMTPConfig{Ports: slices.Clone(c.Ports), CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize, Selector: selector}
}

func (h *Hunter) smtpEventAnalysisFingerprint(base string) string {
	if h.config.SMTPEvents == nil {
		return base
	}
	encoded, err := json.Marshal(struct {
		SMTP                       *SMTPEventConfig
		NoFilterPolicy, CaptureBPF string
	}{h.config.SMTPEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
	if err != nil {
		panic(fmt.Sprintf("encode SMTP event selection configuration: %v", err))
	}
	const revision = "smtp-completed-selection-v2"
	digest := sha256.Sum256(append([]byte(base+"\x00"+revision+"\x00"), encoded...))
	return revision + ":" + hex.EncodeToString(digest[:])
}

func smtpEventFilterCatalog(requested []string) []string {
	catalog := concreteCaptureFilterCatalog(requested, false, false, true, false)
	result := catalog[:0]
	for _, kind := range catalog {
		switch kind {
		case "bpf", "ip_address", "email_address", "email_subject":
			result = append(result, kind)
		}
	}
	return result
}
