package email

// FilterDiagnosticCounts is a content-free configuration summary. It carries
// counts rather than selector text, usernames, addresses, mailboxes or keywords.
type FilterDiagnosticCounts struct {
	Addresses  int `json:"addresses"`
	Senders    int `json:"senders"`
	Recipients int `json:"recipients"`
	Subjects   int `json:"subjects"`
	Mailboxes  int `json:"mailboxes"`
	Commands   int `json:"commands"`
	Keywords   int `json:"keywords"`
}

func ConfiguredFilterDiagnosticCounts() FilterDiagnosticCounts {
	config := buildContentFilterConfig()
	return FilterDiagnosticCounts{len(config.AddressPatterns), len(config.SenderPatterns), len(config.RecipientPatterns), len(config.SubjectPatterns), len(config.MailboxPatterns), len(config.CommandPatterns), len(config.Keywords)}
}
