//go:build hunter || all

package hunt

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	hunterEmailCaptureBodySetting = cmdutil.BoolSetting{Key: "hunter.email.capture_body", Flag: "capture-body", Environment: "LIPPYCAT_HUNTER_EMAIL_CAPTURE_BODY"}

	// Email-specific flags for hunter mode
	hunterEmailPorts     string
	hunterEmailImapPorts string
	hunterEmailPop3Ports string
	hunterEmailProtocol  string

	// Content filter flags for local filtering (in addition to processor-pushed filters)
	hunterEmailSender    string // Sender address patterns (comma-separated)
	hunterEmailRecipient string // Recipient address patterns (comma-separated)
	hunterEmailSubject   string // Subject patterns (comma-separated)
	hunterEmailKeywords  string // Body/subject keyword patterns (comma-separated)
	hunterEmailMailbox   string // IMAP mailbox name patterns (comma-separated)
	hunterEmailCommand   string // IMAP/POP3 command patterns (comma-separated)
	hunterCaptureBody    bool   // Enable body capture for keyword filtering
	hunterMaxBodySize    int    // Max body size to capture (bytes)
)

var emailHuntCmd = &cobra.Command{
	Use:   "email",
	Short: "Run as Email hunter with SMTP filtering",
	Long: `Run lippycat in SMTP hunter mode with TCP reassembly and content filtering.

The hunter currently supports plaintext SMTP on configured ports (default: 25,587).
IMAP, POP3, all-protocol mode and implicit TLS content analysis are unsupported
and fail before capture starts. STARTTLS ciphertext is not plaintext email.

Features:
- SMTP TCP stream reassembly
- Envelope sender/recipient and subject filtering (glob patterns)
- Subject keyword matching; body keyword matching requires --capture-body
- Bounded body previews controlled by --max-body-size

Keywords do not enable body capture. Local content filters apply to complete
SMTP transactions; configured capture-policy checks still apply at forwarding.

Example:
  lc hunt email --processor processor:55555
  lc hunt email --processor 192.168.1.100:55555 --interface eth0
  lc hunt email --processor processor:55555 --smtp-port 25,587,2525
  lc hunt email --processor processor:55555 --sender "*@example.com"
  lc hunt email --processor processor:55555 --keywords "confidential,secret" --capture-body`,
	RunE: runEmailHunt,
}

func init() {
	HuntCmd.AddCommand(emailHuntCmd)

	// Protocol selection
	emailHuntCmd.Flags().StringVar(&hunterEmailProtocol, "protocol", "smtp", "Email protocol: smtp (imap, pop3 and all are unsupported)")

	// Port configuration
	emailHuntCmd.Flags().StringVar(&hunterEmailPorts, "smtp-port", "25,587", "Plaintext SMTP ports, comma-separated (implicit TLS ports unsupported)")
	emailHuntCmd.Flags().StringVar(&hunterEmailImapPorts, "imap-port", "143,993", "Unsupported in hunter mode; specifying this option fails startup")
	emailHuntCmd.Flags().StringVar(&hunterEmailPop3Ports, "pop3-port", "110,995", "Unsupported in hunter mode; specifying this option fails startup")

	// Content filter flags for local filtering
	emailHuntCmd.Flags().StringVar(&hunterEmailSender, "sender", "", "Sender address patterns (comma-separated, glob-style)")
	emailHuntCmd.Flags().StringVar(&hunterEmailRecipient, "recipient", "", "Recipient address patterns (comma-separated, glob-style)")
	emailHuntCmd.Flags().StringVar(&hunterEmailSubject, "subject", "", "Subject patterns (comma-separated, glob-style)")
	emailHuntCmd.Flags().StringVar(&hunterEmailKeywords, "keywords", "", "Body/subject keywords (comma-separated)")
	emailHuntCmd.Flags().StringVar(&hunterEmailMailbox, "mailbox", "", "Unsupported in SMTP hunter mode")
	emailHuntCmd.Flags().StringVar(&hunterEmailCommand, "command", "", "Unsupported in SMTP hunter mode")
	cmdutil.RegisterBoolFlag(emailHuntCmd.Flags(), &hunterCaptureBody, hunterEmailCaptureBodySetting, "", "Enable body capture for keyword filtering")
	cmdutil.RegisterCountFlag(emailHuntCmd.Flags(), &hunterMaxBodySize, hunterEmailBodySizeSetting, "", "Maximum captured body preview in bytes (positive decimal integer)")

	// Bind to viper
	_ = viper.BindPFlag("hunter.email.protocol", emailHuntCmd.Flags().Lookup("protocol"))
	_ = viper.BindPFlag("hunter.email.smtp_ports", emailHuntCmd.Flags().Lookup("smtp-port"))
	_ = viper.BindPFlag("hunter.email.imap_ports", emailHuntCmd.Flags().Lookup("imap-port"))
	_ = viper.BindPFlag("hunter.email.pop3_ports", emailHuntCmd.Flags().Lookup("pop3-port"))
	_ = viper.BindPFlag("hunter.email.sender", emailHuntCmd.Flags().Lookup("sender"))
	_ = viper.BindPFlag("hunter.email.recipient", emailHuntCmd.Flags().Lookup("recipient"))
	_ = viper.BindPFlag("hunter.email.subject", emailHuntCmd.Flags().Lookup("subject"))
	_ = viper.BindPFlag("hunter.email.keywords", emailHuntCmd.Flags().Lookup("keywords"))
	_ = viper.BindPFlag("hunter.email.mailbox", emailHuntCmd.Flags().Lookup("mailbox"))
	_ = viper.BindPFlag("hunter.email.command", emailHuntCmd.Flags().Lookup("command"))
	_ = viper.BindPFlag("hunter.email.capture_body", emailHuntCmd.Flags().Lookup("capture-body"))
	_ = viper.BindPFlag("hunter.email.max_body_size", emailHuntCmd.Flags().Lookup("max-body-size"))
}

func runEmailHunt(cmd *cobra.Command, args []string) error {
	mailConfig, err := resolveHunterEmailConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	_, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if securityErr != nil {
		return securityErr
	}
	logger.Info("Starting lippycat in SMTP hunter mode")
	protocol, ports := mailConfig.Protocol, mailConfig.Ports

	// Build email filter
	filterBuilder := email.NewFilterBuilder()
	common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return err
	}
	baseBPFFilter := common.BPFFilter
	filterConfig := email.FilterConfig{
		Ports:      ports,
		Protocol:   protocol,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := filterBuilder.Build(filterConfig)

	logger.Info("Email BPF filter configured",
		"protocol", protocol,
		"ports", ports)

	// Get configuration (reuse flags from parent command)
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("email", effectiveBPFFilter), common)
	if err != nil {
		return err
	}

	// Validate TLS configuration: CA file required when TLS is enabled
	if config.TLSEnabled && config.TLSCAFile == "" && !config.TLSSkipVerify {
		return fmt.Errorf("TLS enabled but no CA certificate provided\n\n" +
			"For TLS connections, provide a CA certificate: --tls-ca=/path/to/ca.crt\n" +
			"Or skip verification (INSECURE - testing only): --tls-skip-verify\n" +
			"Or disable TLS entirely (NOT RECOMMENDED): --insecure")
	}

	// Display security banner
	if !config.TLSEnabled {
		logger.Warn("═══════════════════════════════════════════════════════════")
		logger.Warn("  SECURITY WARNING: TLS ENCRYPTION DISABLED")
		logger.Warn("  Packet data will be transmitted in CLEARTEXT")
		logger.Warn("  This mode should ONLY be used in trusted networks")
		logger.Warn("═══════════════════════════════════════════════════════════")
	} else {
		logger.Info("═══════════════════════════════════════════════════════════")
		logger.Info("  Security: TLS ENABLED ✓")
		logger.Info("  All traffic to processor will be encrypted")
		logger.Info("═══════════════════════════════════════════════════════════")
	}

	// Validate configuration
	if len(config.Processors) == 0 {
		return fmt.Errorf("processor address is required (use --processor or --processors)")
	}

	logger.Info("Email Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"smtp_ports", ports)

	return runCatalogHunterRuntime(config, "email", hunterRuntimeHooks{
		setup: func(ctx context.Context, h *hunter.Hunter) (func(), error) {
			contentFilter := email.NewContentFilter(mailConfig.Content)
			smtpConfig := email.SMTPStreamFactoryConfig{
				MaxGoroutines: 1000, CleanupInterval: 30 * time.Second, ServerPorts: ports,
				CaptureBody: mailConfig.CaptureBody, MaxBodySize: mailConfig.MaxBodySize,
			}
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, contentFilter, smtpConfig)
			if err != nil {
				return nil, err
			}
			h.SetPacketProcessor(processor)
			logger.Info("SMTP hunter initialized with TCP reassembly and content filtering",
				"protocol", protocol, "has_sender_filter", len(mailConfig.Content.SenderPatterns) > 0,
				"has_recipient_filter", len(mailConfig.Content.RecipientPatterns) > 0,
				"has_subject_filter", len(mailConfig.Content.SubjectPatterns) > 0,
				"has_keywords", len(mailConfig.Content.Keywords) > 0, "capture_body", smtpConfig.CaptureBody)
			return processor.Close, nil
		},
	})
}

// splitAndTrim splits a comma-separated string and trims whitespace.
func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}
