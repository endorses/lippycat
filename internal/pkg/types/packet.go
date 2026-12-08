package types

import (
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/google/gopacket/layers"
)

// PacketDisplay represents a packet for display purposes.
// This type is shared between capture, remote capture, and TUI components.
type PacketDisplay struct {
	// FileFacts describes immutable physical provenance, never local authority.
	FileFacts *FilePacketFacts `json:",omitempty" offline:"-"`

	// DeferredConsumerAdmission is a local custody lease factory. It conveys no
	// capture selection, replay classification, or authorization.
	DeferredConsumerAdmission func() (func(), error) `json:"-" yaml:"-" offline:"-"`

	Original   *packetview.OriginalRecord `json:"-" yaml:"-" offline:"-"`
	ViewRecipe *packetview.Recipe         `json:"-" yaml:"-"`
	// CaptureCallKey is private analysis ownership, independent of the original
	// SIP Call-ID. ReplayPass is stamped by the local source, never by a peer.
	CaptureScope   string `json:"-" yaml:"-" offline:"-"`
	CaptureCallKey string `json:"-" yaml:"-" offline:"-"`
	ReplayPass     uint32 `json:"-" yaml:"-" offline:"-"`

	// LISignalingOnly carries a local output restriction through deferred LI
	// correlation. A signaling observation with this restriction cannot update
	// media state or supply X3-only evidence.
	LISignalingOnly bool `json:"-" yaml:"-" offline:"-"`

	ObservationDomain      uint32 `json:",omitempty"`
	ObservationDomainKnown bool   `json:",omitempty"`
	CaptureID              uint64 `json:"-" offline:"-"` // TUI arrival identity; scoped to the active capture/dataset.
	Timestamp              time.Time
	SrcIP                  string
	DstIP                  string
	SrcPort                string
	DstPort                string
	Protocol               string
	Transport              uint8 // IP transport protocol number; zero when unknown, independent of application Protocol.
	Length                 int
	Info                   string
	RawData                []byte          // Raw packet bytes for hex dump
	NodeID                 string          // Source node identifier: "Local", hunter_id, or processor_id
	Interface              string          // Network interface where packet was captured
	VoIPData               *VoIPMetadata   // Parsed VoIP metadata (nil if not VoIP)
	DNSData                *DNSMetadata    // Parsed DNS metadata (nil if not DNS)
	EmailData              *EmailMetadata  // Parsed Email metadata (nil if not email)
	TLSData                *TLSMetadata    // Parsed TLS metadata (nil if not TLS handshake)
	HTTPData               *HTTPMetadata   // Parsed HTTP metadata (nil if not HTTP)
	LinkType               layers.LinkType // Link layer type for PCAP writing
	RADIUSData             *RADIUSMetadata `json:",omitempty"` // Safe RADIUS observation summary
}

// AccessNetworkInfo contains parsed P-Access-Network-Info header data (3GPP TS 24.229).
// This header provides access network information for VoLTE/VoWiFi sessions.
type AccessNetworkInfo struct {
	AccessType string            `json:"access_type"`          // "IEEE-802.11", "3GPP-E-UTRAN", "3GPP-GERAN", "3GPP-UTRAN", "3GPP-NR"
	BSSID      string            `json:"bssid,omitempty"`      // WiFi AP MAC (from i-wlan-node-id)
	CellID     string            `json:"cell_id,omitempty"`    // Cellular cell ID (from cgi-3gpp, utran-cell-id-3gpp, ecgi, ncgi)
	LocalIP    string            `json:"local_ip,omitempty"`   // UE local IP address
	Parameters map[string]string `json:"parameters,omitempty"` // Additional parameters
}

// VoIPMetadata contains parsed VoIP protocol information.
type VoIPMetadata struct {
	// SIP fields
	CallID      string
	Method      string // SIP method (INVITE, ACK, etc.)
	CSeqMethod  string // CSeq header method token (recovers a response's transaction method)
	CSeqNumber  uint64
	ViaBranch   string
	Status      int               // SIP response code
	From        string            // SIP From header
	To          string            // SIP To header
	FromTag     string            // SIP From tag parameter (for dialog correlation)
	ToTag       string            // SIP To tag parameter (for dialog correlation)
	User        string            // Username from URI
	SMS         *sms.Message      // Owned SMS-over-IMS segment and optional assembly result
	ContentType string            // Content-Type header
	Body        string            // SIP message body (for MESSAGE method, limited size)
	Headers     map[string]string // All SIP headers
	RawSIP      []byte            // Raw SIP message bytes (application layer only, for LI)

	// 3GPP IMS identifiers (for LI filtering)
	IMSI string // International Mobile Subscriber Identity (15 digits from Authorization/P-Asserted-Identity)
	IMEI string // International Mobile Equipment Identity (15 digits from Contact +sip.instance)

	// 3GPP IMS network information (for location/network context)
	AccessNetworkInfo *AccessNetworkInfo // P-Access-Network-Info header data
	VisitedNetworkID  string             // P-Visited-Network-ID header value (network name)

	// RTP fields
	IsRTP       bool   // Whether this is an RTP packet
	SSRC        uint32 // RTP SSRC
	PayloadType uint8  // RTP payload type
	SequenceNum uint16 // RTP sequence number
	SeqNumber   uint16 // Alias for SequenceNum (for compatibility)
	Timestamp   uint32 // RTP timestamp
	Codec       string // RTP codec (if applicable)

	// Merge field - set when SIP arrives for an existing RTP-only call
	MergeFromCallID string // Synthetic CallID (rtp-*) to merge from
}

// DNSMetadata contains parsed DNS protocol information.
type DNSMetadata struct {
	// Header fields
	TransactionID uint16 // DNS transaction ID for query/response correlation
	IsResponse    bool   // True if response, false if query
	Opcode        string // Operation type (QUERY, IQUERY, STATUS, NOTIFY, UPDATE, DSO)
	ResponseCode  string // Response code (NOERROR, NXDOMAIN, SERVFAIL, etc.)

	// Header flags
	Authoritative      bool // AA: Authoritative Answer
	Truncated          bool // TC: Message truncated
	RecursionDesired   bool // RD: Recursion Desired
	RecursionAvailable bool // RA: Recursion Available
	AuthenticatedData  bool // AD: Authenticated Data (DNSSEC)
	CheckingDisabled   bool // CD: Checking Disabled (DNSSEC)

	// Record counts
	QuestionCount   uint16 // Number of questions
	AnswerCount     uint16 // Number of answer records
	AuthorityCount  uint16 // Number of authority records
	AdditionalCount uint16 // Number of additional records

	// Query information (parsed from question section)
	QueryName  string // Queried domain name (e.g., "example.com")
	QueryType  string // Record type (A, AAAA, MX, CNAME, TXT, etc.)
	QueryClass string // Query class (usually IN for Internet)

	// Response information (parsed from answer section)
	Answers []DNSAnswer // Parsed answer records

	// Correlation and timing
	QueryResponseTimeMs int64 // Response latency (only for correlated responses)
	CorrelatedQuery     bool  // True if response was correlated with a query

	// Security analysis
	TunnelingScore float64 // DNS tunneling probability (0.0-1.0)
	EntropyScore   float64 // Entropy of query name (for tunneling detection)
}

// DNSAnswer represents a single DNS answer record.
type DNSAnswer struct {
	Name  string // Domain name
	Type  string // Record type (A, AAAA, CNAME, etc.)
	Class string // Record class (usually IN)
	TTL   uint32 // Time to live in seconds
	Data  string // Answer data (IP address, CNAME target, etc.)
}

// EmailMetadata contains parsed email protocol information (SMTP/IMAP/POP3).
type EmailMetadata struct {
	// Protocol identification
	Protocol string // "SMTP", "IMAP", "POP3"
	IsServer bool   // True if from server, false if from client

	// SMTP envelope (extracted during SMTP transaction)
	MailFrom    string   // MAIL FROM address
	RcptTo      []string // RCPT TO addresses
	Subject     string   // Subject header from DATA
	MessageID   string   // Message-ID header for correlation
	ContentType string   // MIME Content-Type header

	// SMTP transaction state
	Command      string // Current command (HELO, EHLO, MAIL, RCPT, DATA, etc.)
	ResponseCode int    // Response code (220, 250, 354, etc.)
	ResponseText string // Response text

	// TLS/Security
	STARTTLSOffered   bool // Server advertised STARTTLS
	STARTTLSRequested bool // Client requested STARTTLS
	Encrypted         bool // Session is encrypted (after STARTTLS)

	// Authentication
	AuthMethod string // AUTH method (PLAIN, LOGIN, CRAM-MD5)
	AuthUser   string // Authenticated username (if available)

	// Session tracking
	SessionID    string    // Unique session identifier (for correlation)
	ServerBanner string    // Initial server banner (220 greeting)
	ClientHelo   string    // HELO/EHLO hostname
	Timestamp    time.Time // Message timestamp

	// Size information
	MessageSize int // SIZE parameter or actual message size

	// Body content (opt-in capture)
	BodyPreview   string // Body preview (limited to configured max size)
	BodySize      int    // Full body size in bytes
	BodyTruncated bool   // True if body was truncated due to size limit

	// Correlation and timing
	TransactionTimeMs int64 // Transaction completion time
	Correlated        bool  // True if response was correlated with command

	// IMAP-specific fields
	IMAPTag         string   // IMAP command tag (e.g., "A001", "B002")
	IMAPCommand     string   // IMAP command (SELECT, FETCH, SEARCH, LOGIN, etc.)
	IMAPMailbox     string   // Currently selected mailbox (e.g., "INBOX")
	IMAPUID         uint32   // Message UID (for UID commands)
	IMAPSeqNum      uint32   // Message sequence number
	IMAPStatus      string   // Response status (OK, NO, BAD)
	IMAPFlags       []string // Message flags (\Seen, \Answered, \Deleted, etc.)
	IMAPExists      uint32   // EXISTS count (number of messages in mailbox)
	IMAPRecent      uint32   // RECENT count (new messages since last select)
	IMAPUIDNext     uint32   // UIDNEXT (predicted next UID)
	IMAPUIDValidity uint32   // UIDVALIDITY (mailbox unique identifier)

	// POP3-specific fields
	POP3Command   string // POP3 command (USER, PASS, RETR, LIST, DELE, etc.)
	POP3Status    string // Response status (+OK, -ERR)
	POP3MsgNum    uint32 // Message number (for RETR, DELE, TOP, etc.)
	POP3MsgSize   uint32 // Message size in bytes
	POP3MsgCount  uint32 // Total message count (from STAT)
	POP3TotalSize uint64 // Total mailbox size (from STAT)
}

// TLSMetadata contains parsed TLS handshake information.
type TLSMetadata struct {
	// TLS version information
	Version       string // Human-readable version (e.g., "TLS 1.3")
	VersionRaw    uint16 // Hello wire legacy_version; independent of advertised/selected Version
	RecordVersion uint16 // Record layer version (may differ from handshake version)

	// Handshake information
	HandshakeType string // "ClientHello", "ServerHello", "HelloRetryRequest", "Certificate", etc.
	IsServer      bool   // True for ServerHello or HelloRetryRequest, false for ClientHello
	SessionID     string // Hex-encoded session ID

	// SNI (Server Name Indication)
	SNI string // Server hostname from ClientHello extension

	// ClientHelloObserved is true only for a completely framed ClientHello.
	// False means ECH availability is unknown (including legacy metadata).
	ClientHelloObserved bool
	// ECHOffered records presence of extension 65037, including GREASE offers.
	// It does not establish server acceptance or reveal an inner ClientHello.
	ECHOffered bool

	// ClientHello data (if ClientHello)
	CipherSuites      []uint16 // Advertised cipher suites
	Extensions        []uint16 // Extension types
	SupportedVersions []uint16 // Advertised supported_versions entries, in wire order
	SupportedGroups   []uint16 // Elliptic curves / named groups
	SignatureAlgos    []uint16 // Signature algorithms
	ECPointFormats    []uint8  // EC point formats
	ALPNProtocols     []string // ALPN protocols (e.g., ["h2", "http/1.1"])

	// ServerHello data (if ServerHello)
	SelectedCipher uint16 // Selected cipher suite
	Compression    uint8  // Selected compression method

	// JA3/JA3S fingerprinting (client fingerprint)
	JA3String      string // Full JA3 string (version,ciphers,extensions,curves,formats)
	JA3Fingerprint string // MD5 hash of JA3 string

	// JA3S fingerprinting (server fingerprint)
	JA3SString      string // Full JA3S string (version,cipher,extensions)
	JA3SFingerprint string // MD5 hash of JA3S string

	// JA4 fingerprinting (modern TLS fingerprint)
	JA4String      string // Full JA4 string
	JA4Fingerprint string // JA4 fingerprint

	// Session correlation
	FlowKey         string // "srcIP:srcPort-dstIP:dstPort" for correlation
	CorrelatedPeer  bool   // True if matched with ClientHello/ServerHello pair
	HandshakeTimeMs int64  // Time from ClientHello to ServerHello

	// Security analysis
	RiskScore float64 // Risk score 0.0-1.0 (weak ciphers, old versions, etc.)
	RiskFlags int     // Bitmask of specific risk indicators
}

// HTTPMetadata contains parsed HTTP request/response information.
type HTTPMetadata struct {
	// Request/Response identification
	Type     string // "request" or "response"
	IsServer bool   // True if from server (response), false if from client (request)

	// Request fields
	Method  string // GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH, TRACE, CONNECT
	Path    string // URL path (/api/users, /admin, etc.)
	Version string // HTTP/1.0, HTTP/1.1

	// Response fields
	StatusCode   int    // 200, 404, 500, etc.
	StatusReason string // "OK", "Not Found", "Internal Server Error"

	// Common headers
	Host          string // Host header (request)
	Server        string // Server header (response)
	ContentType   string // Content-Type header
	ContentLength int64  // Content-Length value
	UserAgent     string // User-Agent header (request)

	// Session tracking
	SessionID    string // Connection ID for correlation (flow key)
	RequestTime  int64  // Request timestamp (unix ms)
	ResponseTime int64  // Response RTT (ms)

	// Security analysis
	IsHTTPS bool // Whether connection appears to be HTTPS (TLS)
	HasAuth bool // Authorization header present

	// Correlation and timing
	CorrelatedResponse    bool  // True if response matched with request
	RequestResponseTimeMs int64 // Response latency

	// Additional metadata
	Headers     map[string]string // All headers
	QueryString string            // URL query parameters (after ?)

	// Body content (opt-in capture)
	BodyPreview   string // Body preview (limited to configured max size)
	BodySize      int    // Full body size in bytes
	BodyTruncated bool   // True if body was truncated due to size limit
}

// GetStringField returns a string field value by name for filtering.
// Returns empty string if field doesn't exist.
func (p PacketDisplay) GetStringField(name string) string {
	switch name {
	case "src", "srcip":
		return p.SrcIP
	case "dst", "dstip":
		return p.DstIP
	case "srcport":
		return p.SrcPort
	case "dstport":
		return p.DstPort
	case "protocol":
		return p.Protocol
	case "info":
		return p.Info
	case "node", "nodeid":
		return p.NodeID
	case "interface":
		return p.Interface
	// VoIP fields (from VoIPData)
	case "sip.user":
		if p.VoIPData != nil {
			return p.VoIPData.User
		}
	case "sip.from":
		if p.VoIPData != nil {
			return p.VoIPData.From
		}
	case "sip.to":
		if p.VoIPData != nil {
			return p.VoIPData.To
		}
	case "sip.callid":
		if p.VoIPData != nil {
			return p.VoIPData.CallID
		}
	case "sip.method":
		if p.VoIPData != nil {
			return p.VoIPData.Method
		}
	case "sip.codec":
		if p.VoIPData != nil {
			return p.VoIPData.Codec
		}
	case "sip.fromtag":
		if p.VoIPData != nil {
			return p.VoIPData.FromTag
		}
	case "sip.totag":
		if p.VoIPData != nil {
			return p.VoIPData.ToTag
		}
	case "sip.imsi":
		if p.VoIPData != nil {
			return p.VoIPData.IMSI
		}
	case "sip.imei":
		if p.VoIPData != nil {
			return p.VoIPData.IMEI
		}
	// DNS fields (from DNSData)
	case "dns.query", "dns.name":
		if p.DNSData != nil {
			return p.DNSData.QueryName
		}
	case "dns.type":
		if p.DNSData != nil {
			return p.DNSData.QueryType
		}
	// TLS fields (from TLSData)
	case "tls.sni":
		if p.TLSData != nil {
			return p.TLSData.SNI
		}
	case "tls.ja3":
		if p.TLSData != nil {
			return p.TLSData.JA3Fingerprint
		}
	// HTTP fields (from HTTPData)
	case "http.host":
		if p.HTTPData != nil {
			return p.HTTPData.Host
		}
	case "http.path":
		if p.HTTPData != nil {
			return p.HTTPData.Path
		}
	case "http.method":
		if p.HTTPData != nil {
			return p.HTTPData.Method
		}
	}
	return ""
}

// GetNumericField returns a numeric field value by name for filtering.
// Returns 0 if field doesn't exist or isn't numeric.
func (p PacketDisplay) GetNumericField(name string) float64 {
	switch name {
	case "length", "len":
		return float64(p.Length)
	// VoIP numeric fields
	case "sip.status":
		if p.VoIPData != nil {
			return float64(p.VoIPData.Status)
		}
	case "rtp.seq", "rtp.sequence":
		if p.VoIPData != nil && p.VoIPData.IsRTP {
			return float64(p.VoIPData.SequenceNum)
		}
	case "rtp.ssrc":
		if p.VoIPData != nil && p.VoIPData.IsRTP {
			return float64(p.VoIPData.SSRC)
		}
	// DNS numeric fields
	case "dns.ttl":
		if p.DNSData != nil && len(p.DNSData.Answers) > 0 {
			return float64(p.DNSData.Answers[0].TTL)
		}
	case "dns.latency":
		if p.DNSData != nil {
			return float64(p.DNSData.QueryResponseTimeMs)
		}
	// HTTP numeric fields
	case "http.status":
		if p.HTTPData != nil {
			return float64(p.HTTPData.StatusCode)
		}
	case "http.contentlength":
		if p.HTTPData != nil {
			return float64(p.HTTPData.ContentLength)
		}
	}
	return 0
}

// HasField returns true if the packet has the named field.
func (p PacketDisplay) HasField(name string) bool {
	switch name {
	case "src", "srcip", "dst", "dstip", "srcport", "dstport", "protocol", "info", "node", "nodeid", "interface", "length", "len":
		return true
	case "voip", "sip", "rtp":
		return p.VoIPData != nil
	case "dns":
		return p.DNSData != nil
	case "tls":
		return p.TLSData != nil
	case "http":
		return p.HTTPData != nil
	case "email":
		return p.EmailData != nil
	}
	// Check protocol-specific fields
	if len(name) > 4 && name[:4] == "sip." {
		return p.VoIPData != nil
	}
	if len(name) > 4 && name[:4] == "rtp." {
		return p.VoIPData != nil && p.VoIPData.IsRTP
	}
	if len(name) > 4 && name[:4] == "dns." {
		return p.DNSData != nil
	}
	if len(name) > 4 && name[:4] == "tls." {
		return p.TLSData != nil
	}
	if len(name) > 5 && name[:5] == "http." {
		return p.HTTPData != nil
	}
	return false
}

// RecordType returns "packet" for PacketDisplay records.
func (p PacketDisplay) RecordType() string {
	return "packet"
}

// HunterInfo represents a hunter node's status information.
// This type is shared between processor, remote capture client, and TUI.
type HunterInfo struct {
	TCPCounters                  *management.DiagnosticCounterMetadata
	TCPEstablishedIdleRetentions uint64
	TCPPreRearmDiscardedChunks   uint64
	TCPRearmRejectedChunks       uint64
	TCPRearmKeepaliveChunks      uint64
	TCPOrphanControls            uint64
	TCPAcceptRejectedControls    uint64
	TCPReplacementDroppedBytes   uint64
	PCAPWriter                   *management.PcapWriterTelemetry
	PacketReceiptCounters        *management.PacketReceiptCounters
	PacketQueues                 *data.PacketQueueTelemetry
	Fragments                    *management.FragmentTelemetry        // nil: unavailable; capture epoch is independent from counter lifetime.
	EventLossStatus              *management.EventLossStatus          // nil: unavailable, not an observed empty loss snapshot.
	RawPackets                   *management.RawPacketStatus          // nil: unavailable, not an empty reliable queue.
	ProcessorSelection           *management.ProcessorSelectionStatus // nil: source has not supplied connection details.
	Detector                     *management.DetectorTelemetry        // nil: unavailable or older peer, not reported zero.
	MediaAdmission               *management.MediaAdmissionStatus
	MediaRules                   *management.MediaRuleStatus
	LearnedRules                 *management.LearnedRuleStatus
	ID                           string
	Hostname                     string
	RemoteAddr                   string
	Status                       management.HunterStatus
	ConnectedAt                  int64
	LastHeartbeat                int64
	PacketsCaptured              uint64
	PacketsMatched               uint64
	PacketsForwarded             uint64
	PacketsDropped               uint64
	CounterEpoch                 string // Empty: source counter lifetime unknown.
	CountersSaturated            *bool  // Nil: unknown; true: scoped cumulative counters are lower bounds.
	// Stage losses retain their reported units; they are not additive packet counts.
	CaptureLosses                                    uint64
	AnalysisLosses                                   uint64
	NativeAnalysisLostOriginalRecords                uint64
	NativeAnalysisLostOriginalRecordsKnown           bool
	QueueLosses                                      uint64
	UnsupportedKindLosses                            uint64
	TransportLosses                                  uint64
	CaptureBufferRegularDrops                        uint64
	CaptureBufferSIPDrops                            uint64
	CaptureBufferSIPDemotions                        uint64
	SelectionRevalidationRejectedPacketProducts      uint64
	SelectionRevalidationRejectedPacketProductsKnown bool
	SendErrorPacketProducts                          uint64
	SendErrorPacketProductsKnown                     bool
	ObservedCaptureBoundaryRefusedAttempts           uint64
	ObservedCaptureBoundaryRefusedAttemptsKnown      bool
	PrequeueBoundaryRefusedPacketProducts            uint64
	PrequeueBoundaryRefusedPacketProductsKnown       bool
	QueuedBoundaryRefusedPacketProducts              uint64
	BestEffortHandedOffPacketProducts                uint64
	RawDestinationRefusedPacketProducts              uint64
	SelectedPacketProducts                           uint64
	QueuedBoundaryRefusedPacketProductsKnown         bool
	BestEffortHandedOffPacketProductsKnown           bool
	RawDestinationRefusedPacketProductsKnown         bool
	SelectedPacketProductsKnown                      bool
	BatchQueueRefusedPacketProducts                  uint64
	CaptureQueueRetiredPacketProducts                uint64
	BatchQueueRefusedPacketProductsKnown             bool
	CaptureQueueRetiredPacketProductsKnown           bool
	RetirementDiscards                               uint64
	ShutdownDiscardedPacketProducts                  uint64
	ManagerRetirementDiscardedPacketProducts         uint64
	RetirementDiscardsKnown                          bool // false: unavailable from legacy or absent source statistics
	ShutdownDiscardedPacketProductsKnown             bool // false: unavailable from legacy or absent source statistics
	ManagerRetirementDiscardedPacketProductsKnown    bool // false: unavailable from legacy or absent source statistics
	BatchChannelDrops                                uint64
	CaptureBufferRegularLen                          uint64
	CaptureBufferRegularCapacity                     uint64
	CaptureBufferSIPLen                              uint64
	CaptureBufferSIPCapacity                         uint64
	CaptureBufferOutputLen                           uint64
	CaptureBufferOutputCapacity                      uint64
	ActiveFilters                                    uint32
	SourceStatsReported                              *bool   // nil: legacy unknown; false: no source report; true: source stats object observed.
	StatsUnavailable                                 bool    // No statistics were supplied; zero values are not measurements.
	CPUPercent                                       float64 // Process CPU percentage (100% per core, -1 if unavailable)
	CPUCapacityCores                                 float64 // Effective visible CPU capacity; zero if unknown/older peer
	MetricsSampleTimeNS                              int64   // CPU/memory sample Unix nanoseconds; zero if unknown/older peer
	MemoryRSSBytes                                   uint64  // Process resident set size in bytes
	MemoryRSSAvailable                               bool
	MemoryLimitState                                 management.MemoryLimitState
	MemoryLimitBytes                                 uint64 // Memory limit from cgroup; interpret zero using MemoryLimitState
	Interfaces                                       []string
	ProcessorAddr                                    string                         // Address of processor this hunter belongs to
	Capabilities                                     *management.HunterCapabilities // Hunter capabilities (filter types, etc.)

	ForwardingRepresentationRefusedPacketProducts        uint64
	BestEffortNoStreamPacketProducts                     uint64
	BestEffortEncodingErrorPacketProducts                uint64
	BestEffortDiskWriteFailedPacketProducts              uint64
	BestEffortDiskCapacityRefusedPacketProducts          uint64
	DnsAnalysisLostOriginalRecords                       uint64
	PacketAnalysisLostOriginalRecords                    uint64
	BestEffortDiskReplayDiscardedPacketProducts          uint64
	ForwardingPayloadRefusedPacketProducts               uint64
	ForwardingMetadataRefusedPacketProducts              uint64
	BestEffortDiskReplayDiscardedUnknownRecords          uint64
	BestEffortDiskShutdownDiscardedUnknownRecords        uint64
	BestEffortDiskRetirementDiscardedUnknownRecords      uint64
	ForwardingRepresentationRefusedPacketProductsKnown   bool // false: unavailable from legacy or absent source statistics
	BestEffortNoStreamPacketProductsKnown                bool // false: unavailable from legacy or absent source statistics
	BestEffortEncodingErrorPacketProductsKnown           bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskWriteFailedPacketProductsKnown         bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskCapacityRefusedPacketProductsKnown     bool // false: unavailable from legacy or absent source statistics
	DnsAnalysisLostOriginalRecordsKnown                  bool // false: unavailable from legacy or absent source statistics
	PacketAnalysisLostOriginalRecordsKnown               bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskReplayDiscardedPacketProductsKnown     bool // false: unavailable from legacy or absent source statistics
	ForwardingPayloadRefusedPacketProductsKnown          bool // false: unavailable from legacy or absent source statistics
	ForwardingMetadataRefusedPacketProductsKnown         bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskReplayDiscardedUnknownRecordsKnown     bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskShutdownDiscardedUnknownRecordsKnown   bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskRetirementDiscardedUnknownRecordsKnown bool // false: unavailable from legacy or absent source statistics

	ForwardingMetadataEncodingErrorPacketProducts        uint64
	NativeOriginalConversionFailedAttempts               uint64
	NativeSIPMetadataRetentionRefusedPacketProducts      uint64
	ApplicationFilterRejectedPacketProducts              uint64
	CaptureQueueDestinationRefusedPacketProducts         uint64
	CaptureQueueShutdownRefusedPacketProducts            uint64
	ForwardingMetadataEncodingErrorPacketProductsKnown   bool
	NativeOriginalConversionFailedAttemptsKnown          bool
	NativeSIPMetadataRetentionRefusedPacketProductsKnown bool
	ApplicationFilterRejectedPacketProductsKnown         bool
	CaptureQueueDestinationRefusedPacketProductsKnown    bool
	CaptureQueueShutdownRefusedPacketProductsKnown       bool
}
