//go:build hunter || all

package hunt

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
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
	Short: "Run as Email hunter with SMTP, POP3 or IMAP filtering",
	Long: `Run lippycat in email hunter mode with TCP reassembly and content filtering.

The hunter supports plaintext SMTP (25,587), POP3 (110), IMAP (143), or all
three with disjoint server ports and shared resource limits. POP3, IMAP and all
support packet forwarding only. Implicit TLS content analysis is unsupported.
Successful STARTTLS/STLS makes subsequent traffic opaque.

Features:
- SMTP, POP3 and IMAP TCP stream reassembly
- SMTP envelope or completed POP3/IMAP header sender/recipient and subject filtering
- Subject keyword matching; body keyword matching requires --capture-body
- Bounded body previews controlled by --max-body-size

Keywords do not enable body capture. Local content filters apply to complete
SMTP transactions, POP3 RETR/TOP responses, or unambiguous IMAP FETCH/APPEND
literals with captured tagged OK completion; configured capture-policy checks still apply at forwarding.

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
	flags := emailHuntCmd.Flags()

	// Protocol selection
	protocol := hunterconfig.EmailProtocolSetting
	flags.StringVar(&hunterEmailProtocol, protocol.Flag, protocol.Default, "Email protocol: smtp, pop3, imap or all")

	// Port configuration
	smtp, imap, pop3 := hunterconfig.EmailSMTPPortsSetting, hunterconfig.EmailIMAPPortsSetting, hunterconfig.EmailPOP3PortsSetting
	flags.StringVar(&hunterEmailPorts, smtp.Flag, smtp.Default, "Plaintext SMTP ports, comma-separated (implicit TLS ports unsupported)")
	flags.StringVar(&hunterEmailImapPorts, imap.Flag, imap.Default, "Plaintext IMAP ports, comma-separated (implicit TLS ports unsupported)")
	flags.StringVar(&hunterEmailPop3Ports, pop3.Flag, pop3.Default, "Plaintext POP3 ports, comma-separated (implicit TLS ports unsupported)")

	// Content filter flags for local filtering
	flags.StringVar(&hunterEmailSender, "sender", "", "Sender address patterns (comma-separated, glob-style)")
	flags.StringVar(&hunterEmailRecipient, "recipient", "", "Recipient address patterns (comma-separated, glob-style)")
	flags.StringVar(&hunterEmailSubject, "subject", "", "Subject patterns (comma-separated, glob-style)")
	flags.StringVar(&hunterEmailKeywords, "keywords", "", "Body/subject keywords (comma-separated)")
	flags.StringVar(&hunterEmailMailbox, "mailbox", "", "IMAP mailbox patterns for completed FETCH/APPEND messages (glob-style)")
	flags.StringVar(&hunterEmailCommand, "command", "", "IMAP message command patterns: FETCH or APPEND (glob-style)")
	captureBody, maxBodySize := hunterconfig.EmailCaptureBodySetting, hunterconfig.EmailMaxBodySizeSetting
	cmdutil.RegisterBoolFlag(flags, &hunterCaptureBody, captureBody, "", "Enable body capture for keyword filtering")
	cmdutil.RegisterCountFlag(flags, &hunterMaxBodySize, maxBodySize, "", "Maximum captured body preview in bytes (positive decimal integer)")

	// Bind to viper
	_ = viper.BindPFlag(protocol.Key, flags.Lookup(protocol.Flag))
	_ = viper.BindPFlag(smtp.Key, flags.Lookup(smtp.Flag))
	_ = viper.BindPFlag(imap.Key, flags.Lookup(imap.Flag))
	_ = viper.BindPFlag(pop3.Key, flags.Lookup(pop3.Flag))
	_ = viper.BindPFlag("hunter.email.sender", flags.Lookup("sender"))
	_ = viper.BindPFlag("hunter.email.recipient", flags.Lookup("recipient"))
	_ = viper.BindPFlag("hunter.email.subject", flags.Lookup("subject"))
	_ = viper.BindPFlag("hunter.email.keywords", flags.Lookup("keywords"))
	_ = viper.BindPFlag("hunter.email.mailbox", flags.Lookup("mailbox"))
	_ = viper.BindPFlag("hunter.email.command", flags.Lookup("command"))
	_ = viper.BindPFlag(captureBody.Key, flags.Lookup(captureBody.Flag))
	_ = viper.BindPFlag(maxBodySize.Key, flags.Lookup(maxBodySize.Flag))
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
	logger.Info("Starting lippycat in email hunter mode")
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
		"ports", ports)

	hooks, err := mailConfig.forwardingHooks(&config)
	if err != nil {
		return err
	}
	return runCatalogHunterRuntime(config, "email", hooks)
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
