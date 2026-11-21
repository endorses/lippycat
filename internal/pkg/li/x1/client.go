//go:build li

package x1

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/endorses/lippycat/internal/pkg/li/x1/schema"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

// Default client configuration values.
const (
	// DefaultKeepaliveInterval is the default interval for sending keepalive messages.
	DefaultKeepaliveInterval = 30 * time.Second

	// DefaultRequestTimeout is the default timeout for HTTP requests to ADMF.
	DefaultRequestTimeout = 10 * time.Second

	// DefaultInitialBackoff is the initial backoff duration for retries.
	DefaultInitialBackoff = 1 * time.Second

	// DefaultMaxBackoff is the maximum backoff duration for retries.
	DefaultMaxBackoff = 5 * time.Minute

	// DefaultBackoffMultiplier is the multiplier for exponential backoff.
	DefaultBackoffMultiplier = 2.0

	// DefaultMaxRetries is the default maximum number of retries for notifications.
	DefaultMaxRetries = 3
)

// Report categories defined by the bundled ETSI TS 103 221-1 schema.
const (
	TaskReportTypeAllClear                     = "AllClear"
	TaskReportTypeWarning                      = "Warning"
	TaskReportTypeNonTerminatingFault          = "NonTerminatingFault"
	TaskReportTypeTerminatingFault             = "TerminatingFault"
	TaskReportTypeFullyActionedAndSuccessful   = "FullyActionedAndSuccessful"
	TaskReportTypeFullyActionedAndUnsuccessful = "FullyActionedAndUnsuccessful"
	TaskReportTypeImplicitDeactivation         = "ImplicitDeactivation"

	// Compatibility names retain their public API while using valid wire values.
	TaskReportTypeError = TaskReportTypeNonTerminatingFault
	// Progress is informational; it does not assert that activation completed.
	TaskReportTypeTaskProgress                 = TaskReportTypeAllClear
	TaskReportTypeActivationAcknowledgement    = TaskReportTypeFullyActionedAndSuccessful
	TaskReportTypeDeactivationAcknowledgement  = TaskReportTypeFullyActionedAndSuccessful
	DestinationReportTypeDeliveryError         = TaskReportTypeNonTerminatingFault
	DestinationReportTypeDeliveryRecovered     = TaskReportTypeAllClear
	DestinationReportTypeConnectionLost        = TaskReportTypeNonTerminatingFault
	DestinationReportTypeConnectionEstablished = TaskReportTypeAllClear
	NEIssueTypeStartup                         = "Alert"
	NEIssueTypeShutdown                        = "Alert"
	NEIssueTypeWarning                         = "Warning"
	NEIssueTypeError                           = "FaultReport"
	NEIssueTypeFaultCleared                    = "FaultCleared"
)

// Errors returned by the client.
var (
	// ErrClientStopped indicates the client has been stopped.
	ErrClientStopped = errors.New("X1 client stopped")

	// ErrNoADMFEndpoint indicates no ADMF endpoint is configured.
	ErrNoADMFEndpoint = errors.New("no ADMF endpoint configured")

	// ErrRequestFailed indicates an HTTP request to ADMF failed.
	ErrRequestFailed = errors.New("ADMF request failed")

	// ErrInvalidAcknowledgment indicates a successful HTTP response without a
	// valid, correlated X1 acknowledgment. Retrying the same peer immediately
	// will not fix its protocol response; the caller may retry on its schedule.
	ErrInvalidAcknowledgment = errors.New("invalid X1 acknowledgment")

	// ErrIncompleteGetAllDetailsResponse indicates missing mandatory snapshot sections.
	ErrIncompleteGetAllDetailsResponse = errors.New("incomplete GetAllDetails response")

	// ErrADMFError indicates the ADMF returned an X1 error response.
	ErrADMFError = errors.New("ADMF error response")
)

// ADMFError represents a structured error response from the ADMF.
type ADMFError struct {
	// ErrorCode is the ETSI-defined error code.
	ErrorCode int

	// ErrorDescription is the human-readable error description.
	ErrorDescription string

	// RequestMessageType is the type of request that caused the error.
	RequestMessageType string
}

// Error implements the error interface.
func (e *ADMFError) Error() string {
	return fmt.Sprintf("ADMF error %d: %s (request: %s)", e.ErrorCode, e.ErrorDescription, e.RequestMessageType)
}

// Unwrap allows errors.Is to match ErrADMFError.
func (e *ADMFError) Unwrap() error {
	return ErrADMFError
}

// IsUnsupportedOperation returns true if the ADMF returned an "unsupported operation" error.
func (e *ADMFError) IsUnsupportedOperation() bool {
	return e.ErrorCode == ErrorCodeUnsupportedOperation || e.ErrorCode == 1080
}

// ETSI TS 103 221-1 error codes used by the client.
const (
	// ErrorCodeUnsupportedOperation indicates the ADMF does not support the requested operation.
	ErrorCodeUnsupportedOperation = 7
)

// ClientConfig holds configuration for the X1 client.
type ClientConfig struct {
	// ADMFEndpoint is the HTTPS URL of the ADMF (e.g., "https://admf.example.com:8443").
	ADMFEndpoint string

	// ADMFIdentifier is the ADMF identifier included in outbound X1 messages.
	// Per ETSI TS 103 221-1, this identifies the ADMF the message is addressed to.
	// If empty, it is learned from the first inbound X1 request from the ADMF.
	ADMFIdentifier string

	// NEIdentifier is the network element identifier for X1 messages.
	NEIdentifier string

	// Version is the X1 protocol version (default: DefaultProtocolVersion).
	Version string

	// TLSCertFile is the path to the client TLS certificate for mutual TLS.
	TLSCertFile string

	// TLSKeyFile is the path to the client TLS private key.
	TLSKeyFile string

	// TLSCAFile is the path to the CA certificate for ADMF server verification.
	TLSCAFile string

	// KeepaliveInterval is the interval for sending keepalive messages.
	// Set to 0 to disable keepalive.
	KeepaliveInterval time.Duration

	// RequestTimeout is the timeout for HTTP requests to ADMF.
	RequestTimeout time.Duration

	// InitialBackoff is the initial backoff duration for retries.
	InitialBackoff time.Duration

	// MaxBackoff is the maximum backoff duration for retries.
	MaxBackoff time.Duration

	// BackoffMultiplier is the multiplier for exponential backoff.
	BackoffMultiplier float64

	// MaxRetries is the maximum number of retries for notifications.
	MaxRetries int
}

// DefaultClientConfig returns a ClientConfig with default values.
func DefaultClientConfig() ClientConfig {
	hostname, _ := os.Hostname()
	return ClientConfig{
		NEIdentifier:      hostname,
		Version:           DefaultProtocolVersion,
		KeepaliveInterval: DefaultKeepaliveInterval,
		RequestTimeout:    DefaultRequestTimeout,
		InitialBackoff:    DefaultInitialBackoff,
		MaxBackoff:        DefaultMaxBackoff,
		BackoffMultiplier: DefaultBackoffMultiplier,
		MaxRetries:        DefaultMaxRetries,
	}
}

// ClientStats contains X1 client statistics.
type ClientStats struct {
	// CounterEpoch and CountersSaturated qualify only the eight cumulative
	// sent/failed outcomes, not LastKeepalive health or LastError.
	CounterEpoch      string
	CountersSaturated bool

	// KeepalivesSent is the number of keepalive messages sent.
	KeepalivesSent uint64

	// KeepalivesFailed is the number of failed keepalive attempts.
	KeepalivesFailed uint64

	// TaskReportsSent is the number of task reports sent.
	TaskReportsSent uint64

	// TaskReportsFailed is the number of failed task report attempts.
	TaskReportsFailed uint64

	// DestinationReportsSent is the number of destination reports sent.
	DestinationReportsSent uint64

	// DestinationReportsFailed is the number of failed destination report attempts.
	DestinationReportsFailed uint64

	// NEReportsSent is the number of NE reports sent.
	NEReportsSent uint64

	// NEReportsFailed is the number of failed NE report attempts.
	NEReportsFailed uint64

	// LastKeepalive is the time of the last successful keepalive.
	LastKeepalive time.Time

	// LastError is the most recent error (if any).
	LastError string
}

// Client sends X1 notifications to the ADMF.
//
// The client provides:
//   - Keepalive heartbeat messages
//   - Task issue reports (errors, progress)
//   - Destination issue reports (delivery errors)
//   - NE issue reports (startup, shutdown, warnings)
//   - Automatic retry with exponential backoff
type Client struct {
	config ClientConfig

	// httpClient is the HTTP client for ADMF communication.
	httpClient *http.Client

	// mu protects stats and admfIdentifier.
	mu sync.RWMutex

	// stats holds client statistics.
	stats ClientStats

	// admfIdentifier is the ADMF identifier for outbound messages.
	// Initialized from config; updated when learned from inbound requests.
	admfIdentifier string

	// stopChan signals shutdown.
	stopChan chan struct{}

	// wg tracks background goroutines.
	wg sync.WaitGroup

	// stopped indicates the client has been stopped.
	stopped atomic.Bool
}

// NewClient creates a new X1 client.
func NewClient(config ClientConfig) (*Client, error) {
	if config.ADMFEndpoint == "" {
		return nil, ErrNoADMFEndpoint
	}

	// Apply defaults.
	if config.NEIdentifier == "" {
		hostname, _ := os.Hostname()
		config.NEIdentifier = hostname
	}
	if config.Version == "" {
		config.Version = DefaultProtocolVersion
	}
	if config.KeepaliveInterval == 0 {
		config.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if config.RequestTimeout == 0 {
		config.RequestTimeout = DefaultRequestTimeout
	}
	if config.InitialBackoff == 0 {
		config.InitialBackoff = DefaultInitialBackoff
	}
	if config.MaxBackoff == 0 {
		config.MaxBackoff = DefaultMaxBackoff
	}
	if config.BackoffMultiplier == 0 {
		config.BackoffMultiplier = DefaultBackoffMultiplier
	}
	if config.MaxRetries == 0 {
		config.MaxRetries = DefaultMaxRetries
	}

	// Build TLS config.
	tlsConfig, err := buildClientTLSConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to build TLS config: %w", err)
	}

	// Create HTTP client with TLS.
	transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 5,
		IdleConnTimeout:     90 * time.Second,
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   config.RequestTimeout,
	}

	return &Client{
		config:         config,
		stats:          ClientStats{CounterEpoch: rand.Text()},
		httpClient:     httpClient,
		stopChan:       make(chan struct{}),
		admfIdentifier: config.ADMFIdentifier,
	}, nil
}

// buildClientTLSConfig builds the TLS configuration for ADMF communication.
func buildClientTLSConfig(config ClientConfig) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Secure cipher suites - TLS 1.3 suites are automatically preferred when available
		CipherSuites: []uint16{
			// TLS 1.2 cipher suites (TLS 1.3 ciphers are handled automatically by Go)
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}

	// Load client certificate if provided (for mutual TLS).
	if config.TLSCertFile != "" && config.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	// Load CA certificate if provided.
	if config.TLSCAFile != "" {
		caCert, err := os.ReadFile(config.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}

		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA certificate")
		}

		tlsConfig.RootCAs = certPool
	}

	return tlsConfig, nil
}

// Start begins the client's background operations (keepalive).
func (c *Client) Start() {
	if c.config.KeepaliveInterval > 0 {
		c.wg.Add(1)
		go c.keepaliveLoop()
	}

	logger.Info("X1 client started",
		"admf_endpoint", c.config.ADMFEndpoint,
		"keepalive_interval", c.config.KeepaliveInterval,
	)
}

// Stop gracefully shuts down the client.
func (c *Client) Stop() {
	c.stopped.Store(true)
	close(c.stopChan)
	c.wg.Wait()

	c.mu.RLock()
	stats := c.stats
	c.mu.RUnlock()

	version := uint32(0)
	if stats.CounterEpoch != "" {
		version = 1
	}
	logger.Info("X1 client stopped",
		"counter_version", version,
		"counter_epoch", stats.CounterEpoch,
		"counters_saturated", stats.CountersSaturated,
		"keepalives_sent", stats.KeepalivesSent,
		"task_reports_sent", stats.TaskReportsSent,
	)
}

// keepaliveLoop sends periodic keepalive messages to ADMF.
func (c *Client) keepaliveLoop() {
	defer c.wg.Done()

	ticker := time.NewTicker(c.config.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			if c.recordKeepaliveResult(c.SendKeepalive(context.Background())) {
				return
			}
		}
	}
}

// recordKeepaliveResult updates keepalive observability and reports whether the
// loop should terminate. A keepalive rejected because Stop has begun is normal
// shutdown, not an operational delivery failure.
func (c *Client) recordKeepaliveResult(err error) bool {
	if errors.Is(err, ErrClientStopped) {
		return true
	}
	if err != nil {
		c.mu.Lock()
		c.stats.addCounter(&c.stats.KeepalivesFailed, 1)
		c.stats.LastError = err.Error()
		c.mu.Unlock()

		logger.Warn("X1 keepalive failed", "error", err, "admf", c.config.ADMFEndpoint)
		return false
	}

	c.mu.Lock()
	c.stats.addCounter(&c.stats.KeepalivesSent, 1)
	c.stats.LastKeepalive = time.Now()
	c.mu.Unlock()

	logger.Debug("X1 keepalive sent", "admf", c.config.ADMFEndpoint)
	return false
}

// SendKeepalive sends a keepalive message to ADMF.
func (c *Client) SendKeepalive(ctx context.Context) error {
	if c.stopped.Load() {
		return ErrClientStopped
	}

	req := &schema.KeepaliveRequest{
		X1RequestMessage: c.buildRequestMessage(),
	}

	return c.sendRequestWithRetry(ctx, "KeepaliveRequest", req)
}

// ReportTaskError reports a nonterminating task fault. It does not deactivate the task.
func (c *Client) ReportTaskError(ctx context.Context, xid uuid.UUID, errorCode int, details string) error {
	return c.reportTaskIssue(ctx, xid, TaskReportTypeNonTerminatingFault, &errorCode, details)
}

// ReportTaskWarning reports unresolved authorization or other task warnings.
func (c *Client) ReportTaskWarning(ctx context.Context, xid uuid.UUID, details string) error {
	return c.reportTaskIssue(ctx, xid, TaskReportTypeWarning, nil, details)
}

// ReportTaskTerminatingFault reports a fault that has terminated task execution.
func (c *Client) ReportTaskTerminatingFault(ctx context.Context, xid uuid.UUID, errorCode int, details string) error {
	return c.reportTaskIssue(ctx, xid, TaskReportTypeTerminatingFault, &errorCode, details)
}

// ReportTaskCompletion reports the outcome of a fully actioned task operation.
func (c *Client) ReportTaskCompletion(ctx context.Context, xid uuid.UUID, successful bool, details string) error {
	reportType := TaskReportTypeFullyActionedAndUnsuccessful
	if successful {
		reportType = TaskReportTypeFullyActionedAndSuccessful
	}
	return c.reportTaskIssue(ctx, xid, reportType, nil, details)
}

// ReportTaskProgress reports informational progress without claiming completion.
func (c *Client) ReportTaskProgress(ctx context.Context, xid uuid.UUID, details string) error {
	return c.reportTaskIssue(ctx, xid, TaskReportTypeAllClear, nil, details)
}

func (c *Client) reportTaskIssue(ctx context.Context, xid uuid.UUID, reportType string, errorCode *int, details string) error {
	if c.stopped.Load() {
		return ErrClientStopped
	}
	xidStr := schema.UUID(xid.String())
	req := &schema.ReportTaskIssueRequest{
		XId: &xidStr, TaskReportType: reportType, TaskIssueErrorCode: errorCode,
		TaskIssueDetails: &details,
	}
	err := c.sendRequestWithRetry(ctx, "ReportTaskIssueRequest", req)
	c.mu.Lock()
	if err != nil {
		c.stats.addCounter(&c.stats.TaskReportsFailed, 1)
		c.stats.LastError = err.Error()
	} else {
		c.stats.addCounter(&c.stats.TaskReportsSent, 1)
	}
	c.mu.Unlock()
	return err
}

// ReportTaskImplicitDeactivation sends an implicit deactivation report for a task to ADMF.
// This is sent when the NE autonomously deactivates a task (e.g., EndTime reached).
func (c *Client) ReportTaskImplicitDeactivation(ctx context.Context, xid uuid.UUID, reason string) error {
	err := c.reportTaskIssue(ctx, xid, TaskReportTypeImplicitDeactivation, nil, reason)

	if err != nil {
		logger.Error("X1 implicit deactivation report failed",
			"xid", xid,
			"error", err,
		)
	} else {
		logger.Info("X1 implicit deactivation reported",
			"xid", xid,
			"reason", reason,
		)
	}

	return err
}

// ReportDestinationIssue sends a destination issue report to ADMF.
// Used for X2/X3 delivery errors and recovery notifications.
func (c *Client) ReportDestinationIssue(ctx context.Context, did uuid.UUID, reportType string, errorCode *int, details string) error {
	if c.stopped.Load() {
		return ErrClientStopped
	}

	if !validTaskReportType(reportType) {
		return fmt.Errorf("invalid destination report type %q", reportType)
	}
	didStr := schema.UUID(did.String())
	req := &schema.ReportDestinationIssueRequest{
		DId:                       &didStr,
		DestinationReportType:     reportType,
		DestinationIssueErrorCode: errorCode,
		DestinationIssueDetails:   &details,
		X1RequestMessage:          c.buildRequestMessage(),
	}

	err := c.sendRequestWithRetry(ctx, "ReportDestinationIssueRequest", req)
	c.mu.Lock()
	if err != nil {
		c.stats.addCounter(&c.stats.DestinationReportsFailed, 1)
		c.stats.LastError = err.Error()
	} else {
		c.stats.addCounter(&c.stats.DestinationReportsSent, 1)
	}
	c.mu.Unlock()

	return err
}

// ReportDeliveryError sends a delivery error report for a destination.
func (c *Client) ReportDeliveryError(ctx context.Context, did uuid.UUID, errorCode int, details string) error {
	return c.ReportDestinationIssue(ctx, did, DestinationReportTypeDeliveryError, &errorCode, details)
}

// ReportDeliveryRecovered sends a delivery recovered notification for a destination.
func (c *Client) ReportDeliveryRecovered(ctx context.Context, did uuid.UUID) error {
	return c.ReportDestinationIssue(ctx, did, DestinationReportTypeDeliveryRecovered, nil, "Delivery recovered")
}

// ReportConnectionLost sends a connection lost report for a destination.
func (c *Client) ReportConnectionLost(ctx context.Context, did uuid.UUID, details string) error {
	return c.ReportDestinationIssue(ctx, did, DestinationReportTypeConnectionLost, nil, details)
}

// ReportConnectionEstablished sends a connection established notification for a destination.
func (c *Client) ReportConnectionEstablished(ctx context.Context, did uuid.UUID) error {
	return c.ReportDestinationIssue(ctx, did, DestinationReportTypeConnectionEstablished, nil, "Connection established")
}

// ReportNEIssue sends an NE issue report to ADMF.
// Used for startup, shutdown, warnings, and errors at the NE level.
func (c *Client) ReportNEIssue(ctx context.Context, issueType string, description string, issueCode *int) error {
	if c.stopped.Load() {
		return ErrClientStopped
	}

	switch issueType {
	case NEIssueTypeStartup, NEIssueTypeWarning, NEIssueTypeError, NEIssueTypeFaultCleared:
	default:
		return fmt.Errorf("invalid NE issue type %q", issueType)
	}
	req := &schema.ReportNEIssueRequest{
		TypeOfNeIssueMessage: issueType,
		Description:          description,
		IssueCode:            issueCode,
	}

	// A resend after a lost request or response is a new X1 transaction,
	// per ETSI TS 103 221-1 clause 5.2.3. Keep the issue itself unchanged.
	err := c.sendRequestWithRetryFactory(ctx, "ReportNEIssueRequest", func() any {
		req.X1RequestMessage = c.buildRequestMessage()
		return req
	})
	c.mu.Lock()
	if err != nil {
		c.stats.addCounter(&c.stats.NEReportsFailed, 1)
		c.stats.LastError = err.Error()
	} else {
		c.stats.addCounter(&c.stats.NEReportsSent, 1)
	}
	c.mu.Unlock()

	return err
}

// ReportStartup sends a startup notification to ADMF.
func (c *Client) ReportStartup(ctx context.Context) error {
	return c.ReportNEIssue(ctx, NEIssueTypeStartup, "Network element started", nil)
}

// ReportShutdown sends a shutdown notification to ADMF.
func (c *Client) ReportShutdown(ctx context.Context) error {
	return c.ReportNEIssue(ctx, NEIssueTypeShutdown, "Network element shutting down", nil)
}

// ReportWarning sends a warning notification to ADMF.
func (c *Client) ReportWarning(ctx context.Context, warningCode int, description string) error {
	return c.ReportNEIssue(ctx, NEIssueTypeWarning, description, &warningCode)
}

// ReportError sends an error notification to ADMF.
func (c *Client) ReportError(ctx context.Context, errorCode int, description string) error {
	return c.ReportNEIssue(ctx, NEIssueTypeError, description, &errorCode)
}

// ReportFaultCleared reports recovery from a previously reported NE fault.
func (c *Client) ReportFaultCleared(ctx context.Context, description string) error {
	return c.ReportNEIssue(ctx, NEIssueTypeFaultCleared, description, nil)
}

func validTaskReportType(value string) bool {
	switch value {
	case TaskReportTypeAllClear, TaskReportTypeWarning, TaskReportTypeNonTerminatingFault,
		TaskReportTypeTerminatingFault, TaskReportTypeImplicitDeactivation,
		TaskReportTypeFullyActionedAndSuccessful, TaskReportTypeFullyActionedAndUnsuccessful:
		return true
	}
	return false
}

// GetAllDetails queries ADMF for all task and destination details.
// Returns the full state including NE status, tasks, and destinations.
func (c *Client) GetAllDetails(ctx context.Context) (*schema.GetAllDetailsResponse, error) {
	if c.stopped.Load() {
		return nil, ErrClientStopped
	}

	req := &schema.GetAllDetailsRequest{
		X1RequestMessage: c.buildRequestMessage(),
	}

	var resp schema.GetAllDetailsResponse
	if err := c.sendQueryRequestWithRetry(ctx, "GetAllDetailsRequest", req, &resp); err != nil {
		return nil, err
	}
	// All three sections are mandatory in TS 103 221-1 clause 6.4.5 and
	// its bundled schema. Missing sections are not evidence of empty state.
	if resp.NeStatusDetails == nil || resp.NeStatusDetails.NeStatus == "" || resp.ListOfTaskResponseDetails == nil || resp.ListOfDestinationResponseDetails == nil {
		return nil, fmt.Errorf("%w: NE status, task list, and destination list are required", ErrIncompleteGetAllDetailsResponse)
	}

	return &resp, nil
}

// GetAllTaskDetails queries ADMF for all task details.
// Returns only task information without destinations or NE status.
func (c *Client) GetAllTaskDetails(ctx context.Context) (*schema.GetAllTaskDetailsResponse, error) {
	if c.stopped.Load() {
		return nil, ErrClientStopped
	}

	req := &schema.GetAllTaskDetailsRequest{
		X1RequestMessage: c.buildRequestMessage(),
	}

	var resp schema.GetAllTaskDetailsResponse
	if err := c.sendQueryRequestWithRetry(ctx, "GetAllTaskDetailsRequest", req, &resp); err != nil {
		return nil, err
	}

	return &resp, nil
}

// GetAllGenericObjectDetails queries the complete generic-object state.
func (c *Client) GetAllGenericObjectDetails(ctx context.Context) (*schema.GetAllGenericObjectDetailsResponse, error) {
	if c.stopped.Load() {
		return nil, ErrClientStopped
	}
	req := &schema.GetAllGenericObjectDetailsRequest{X1RequestMessage: c.buildRequestMessage()}
	var resp schema.GetAllGenericObjectDetailsResponse
	if err := c.sendQueryRequestWithRetry(ctx, "GetAllGenericObjectDetailsRequest", req, &resp); err != nil {
		return nil, err
	}
	if resp.ListOfGenericObjectResponseDetails == nil {
		return nil, ErrIncompleteGetAllDetailsResponse
	}
	return &resp, nil
}

// buildRequestMessage creates the base X1 request message.
func (c *Client) buildRequestMessage() *schema.X1RequestMessage {
	now := formatQualifiedMicrosecondDateTime(time.Now())
	transID := schema.UUID(uuid.New().String())

	c.mu.RLock()
	admfID := c.admfIdentifier
	c.mu.RUnlock()

	return &schema.X1RequestMessage{
		AdmfIdentifier:   admfID,
		NeIdentifier:     c.config.NEIdentifier,
		MessageTimestamp: &now,
		Version:          c.config.Version,
		X1TransactionId:  &transID,
	}
}

// SetADMFIdentifier updates the ADMF identifier used in outbound messages.
// This is called when the ADMF identifies itself in an inbound X1 request.
func (c *Client) SetADMFIdentifier(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.admfIdentifier == "" && id != "" {
		logger.Info("Learned ADMF identifier from inbound request", "admf_id", id)
	}
	c.admfIdentifier = id
}

// marshalWrappedRequest wraps an X1 request in the ETSI-compliant X1Request envelope.
//
// Per ETSI TS 103 221-1, requests must be wrapped as:
//
//	<X1Request xmlns="http://uri.etsi.org/03221/X1/2017/10">
//	  <x1RequestMessage xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="KeepaliveRequest">
//	    ...fields...
//	  </x1RequestMessage>
//	</X1Request>
func marshalWrappedRequest(messageType string, req any) ([]byte, error) {
	// Marshal the inner request to get its XML content.
	inner, err := xml.MarshalIndent(req, "  ", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal inner request: %w", err)
	}

	// Extract inner XML content by stripping the root element tags.
	innerStr := string(inner)
	firstClose := strings.Index(innerStr, ">")
	lastOpen := strings.LastIndex(innerStr, "</")
	if firstClose < 0 || lastOpen < 0 || lastOpen <= firstClose {
		return nil, fmt.Errorf("unexpected XML structure in marshaled request")
	}
	innerContent := innerStr[firstClose+1 : lastOpen]

	// Generated derived request structs declare their extension fields before
	// the embedded X1RequestMessage. encoding/xml follows declaration order,
	// while XSD extension content must contain the base fields first.
	value := reflect.ValueOf(req)
	if value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	if value.Kind() == reflect.Struct {
		baseField := value.FieldByName("X1RequestMessage")
		if baseField.IsValid() && baseField.Kind() == reflect.Pointer && !baseField.IsNil() {
			baseXML, marshalErr := xml.MarshalIndent(baseField.Interface(), "  ", "  ")
			if marshalErr != nil {
				return nil, fmt.Errorf("marshal X1 base request: %w", marshalErr)
			}
			baseString := string(baseXML)
			baseFirstClose := strings.Index(baseString, ">")
			baseLastOpen := strings.LastIndex(baseString, "</")
			if baseFirstClose < 0 || baseLastOpen <= baseFirstClose {
				return nil, fmt.Errorf("unexpected XML structure in marshaled X1 base request")
			}
			baseContent := baseString[baseFirstClose+1 : baseLastOpen]
			trimmedInner := strings.TrimSpace(innerContent)
			trimmedBase := strings.TrimSpace(baseContent)
			if strings.HasSuffix(trimmedInner, trimmedBase) {
				derivedContent := strings.TrimSpace(strings.TrimSuffix(trimmedInner, trimmedBase))
				innerContent = baseContent
				if derivedContent != "" {
					innerContent += "\n  " + derivedContent
				}
			}
		}
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString(`<X1Request xmlns="`)
	buf.WriteString(etsiX1Namespace)
	buf.WriteString("\">\n")
	buf.WriteString(`  <x1RequestMessage xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="`)
	buf.WriteString(messageType)
	buf.WriteString(`">`)
	buf.WriteString(innerContent)
	buf.WriteString("\n  </x1RequestMessage>\n")
	buf.WriteString("</X1Request>")

	return buf.Bytes(), nil
}

// responseContainer is used to unmarshal ADMF XML responses.
// The ADMF wraps responses in <responseContainer> or <X1Response> with child elements.
type responseContainer struct {
	// ErrorResponses captures any <errorResponse> elements.
	ErrorResponses []schema.ErrorResponse `xml:"errorResponse"`

	// RawMessages captures raw <x1ResponseMessage> elements for later unmarshaling.
	RawMessages []rawXML `xml:"x1ResponseMessage"`
}

// rawXML captures raw XML content for deferred unmarshaling.
type rawXML struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Inner   []byte     `xml:",innerxml"`
}

// sendQueryRequestWithRetry sends an X1 query request with exponential backoff retry
// and parses the response into the provided response type.
func (c *Client) sendQueryRequestWithRetry(ctx context.Context, rootElement string, req any, resp any) error {
	backoff := c.config.InitialBackoff
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-c.stopChan:
				return ErrClientStopped
			case <-time.After(backoff):
			}

			backoff = time.Duration(float64(backoff) * c.config.BackoffMultiplier)
			if backoff > c.config.MaxBackoff {
				backoff = c.config.MaxBackoff
			}
		}

		c.refreshRequestMessage(req)
		err := c.sendQueryRequest(ctx, rootElement, req, resp)
		if err == nil {
			return nil
		}

		// Don't retry ADMF application-level errors (e.g., unsupported operation).
		var admfErr *ADMFError
		if errors.As(err, &admfErr) || errors.Is(err, ErrInvalidAcknowledgment) {
			return err
		}

		lastErr = err
		logger.Debug("X1 query request failed, will retry",
			"attempt", attempt+1,
			"max_retries", c.config.MaxRetries,
			"error", err,
			"backoff", backoff,
		)
	}

	return fmt.Errorf("%w: after %d retries: %v", ErrRequestFailed, c.config.MaxRetries, lastErr)
}

// sendQueryRequest sends a single X1 query request and parses the response.
// The resp parameter must be a pointer to the expected response type.
func (c *Client) sendQueryRequest(ctx context.Context, rootElement string, req any, resp any) error {
	// Marshal the request wrapped in X1Request envelope.
	xmlData, err := marshalWrappedRequest(rootElement, req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	// Create HTTP request.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.ADMFEndpoint, bytes.NewReader(xmlData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", contentTypeXML)
	httpReq.Header.Set("Accept", contentTypeXML)

	// Send request.
	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("HTTP request failed: %w", err)
	}
	defer httpResp.Body.Close()

	// Read response body.
	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, schema.MaxResponseXMLBytes+1)) // Detect an oversized response.
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if len(respBody) > schema.MaxResponseXMLBytes {
		return errors.New("X1 query response exceeds the body size limit")
	}

	// Check HTTP status.
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return fmt.Errorf("HTTP status %d: %s", httpResp.StatusCode, string(respBody))
	}

	logger.Debug("X1 query response received",
		"status", httpResp.StatusCode,
		"body_length", len(respBody),
	)

	respBody, err = schema.NormalizeNamespacesBounded(respBody, schema.MaxResponseXMLBytes)
	if err != nil {
		return fmt.Errorf("invalid response XML namespace scope: %w", err)
	}

	// Detect root element to handle top-level ErrorResponse from some ADMFs.
	var rootDetector struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal(respBody, &rootDetector); err == nil {
		if rootDetector.XMLName.Local == "ErrorResponse" || rootDetector.XMLName.Local == "TopLevelErrorResponse" {
			var errResp schema.ErrorResponse
			if err := xml.Unmarshal(respBody, &errResp); err == nil && errResp.ErrorInformation != nil {
				return &ADMFError{
					ErrorCode:          errResp.ErrorInformation.ErrorCode,
					ErrorDescription:   errResp.ErrorInformation.ErrorDescription,
					RequestMessageType: errResp.RequestMessageType,
				}
			}
		}
	}

	// Try to unmarshal as a response container (responseContainer or X1Response)
	// to check for error responses.
	var container responseContainer
	if err := xml.Unmarshal(respBody, &container); err != nil {
		// If container parsing fails, try direct unmarshal into the response type.
		// This handles ADMFs that don't wrap in a container.
		if xmlErr := xml.Unmarshal(respBody, resp); xmlErr != nil {
			return fmt.Errorf("failed to parse response XML: %w (container parse: %v)", xmlErr, err)
		}
		return nil
	}

	expectedType := strings.TrimSuffix(rootElement, "Request") + "Response"
	switch rootDetector.XMLName.Local {
	case "X1Response", "responseContainer":
		if len(container.RawMessages) != 1 && len(container.ErrorResponses) == 0 {
			return errors.New("invalid X1 query response envelope")
		}
		if len(container.RawMessages) == 1 {
			if err := validateQueryResponseType(container.RawMessages[0], expectedType); err != nil {
				return err
			}
		}
	case expectedType:
		var direct rawXML
		if err := xml.Unmarshal(respBody, &direct); err != nil {
			return err
		}
		if err := validateQueryResponseType(direct, expectedType); err != nil {
			return err
		}
	default:
		return errors.New("unexpected X1 query response element")
	}
	// Check for error responses.
	if len(container.ErrorResponses) > 0 {
		errResp := container.ErrorResponses[0]
		if errResp.ErrorInformation != nil {
			return &ADMFError{
				ErrorCode:          errResp.ErrorInformation.ErrorCode,
				ErrorDescription:   errResp.ErrorInformation.ErrorDescription,
				RequestMessageType: errResp.RequestMessageType,
			}
		}
	}
	for _, message := range container.RawMessages {
		for _, attr := range message.Attrs {
			if attr.Name.Local != "type" || localXMLName(attr.Value) != "ErrorResponse" {
				continue
			}
			wrappedXML := []byte("<x1ResponseMessage>" + string(message.Inner) + "</x1ResponseMessage>")
			var errResp schema.ErrorResponse
			if err := xml.Unmarshal(wrappedXML, &errResp); err != nil {
				return fmt.Errorf("failed to parse error response: %w", err)
			}
			if errResp.ErrorInformation != nil {
				return &ADMFError{
					ErrorCode:          errResp.ErrorInformation.ErrorCode,
					ErrorDescription:   errResp.ErrorInformation.ErrorDescription,
					RequestMessageType: errResp.RequestMessageType,
				}
			}
		}
	}
	if rootElement == "GetAllDetailsRequest" {
		if err := validateGetAllDetailsEnvelope(respBody, rootDetector.XMLName.Local, container.RawMessages); err != nil {
			return err
		}
	}

	// Unmarshal the first x1ResponseMessage into the expected response type.
	if len(container.RawMessages) > 0 {
		// Wrap the raw inner XML in a root element for unmarshaling.
		wrappedXML := []byte("<x1ResponseMessage>" + string(container.RawMessages[0].Inner) + "</x1ResponseMessage>")
		if err := xml.Unmarshal(wrappedXML, resp); err != nil {
			return fmt.Errorf("failed to parse response message: %w", err)
		}
		return nil
	}

	// No messages in container — try direct unmarshal as fallback.
	if err := xml.Unmarshal(respBody, resp); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}

	return nil
}

// Keep support for direct and legacy untyped responses, but never interpret
// a different response type or an empty envelope as an authoritative snapshot.
func validateGetAllDetailsEnvelope(data []byte, root string, messages []rawXML) error {
	var attrs []xml.Attr
	switch root {
	case "GetAllDetailsResponse":
		var direct rawXML
		if err := xml.Unmarshal(data, &direct); err != nil {
			return fmt.Errorf("parse GetAllDetails response: %w", err)
		}
		attrs = direct.Attrs
	case "X1Response", "responseContainer":
		if len(messages) != 1 {
			return fmt.Errorf("invalid GetAllDetails response envelope: expected one response message")
		}
		attrs = messages[0].Attrs
	default:
		return fmt.Errorf("unexpected GetAllDetails response element %q", root)
	}
	for _, attr := range attrs {
		if attr.Name.Local == "type" && localXMLName(attr.Value) != "GetAllDetailsResponse" {
			return fmt.Errorf("unexpected GetAllDetails response type %q", localXMLName(attr.Value))
		}
	}
	return nil
}

// localXMLName returns the local part of a lexical XML QName. encoding/xml
// preserves namespace prefixes in attribute values rather than resolving them.
func localXMLName(name string) string {
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// Each resend is a new X1 transaction, including query and keepalive retries.
func (c *Client) refreshRequestMessage(req any) {
	base := c.buildRequestMessage()
	switch request := req.(type) {
	case *schema.KeepaliveRequest:
		request.X1RequestMessage = base
	case *schema.ReportTaskIssueRequest:
		request.X1RequestMessage = base
	case *schema.ReportDestinationIssueRequest:
		request.X1RequestMessage = base
	case *schema.GetAllDetailsRequest:
		request.X1RequestMessage = base
	case *schema.GetAllTaskDetailsRequest:
		request.X1RequestMessage = base
	case *schema.GetAllGenericObjectDetailsRequest:
		request.X1RequestMessage = base
	}
}

// sendRequestWithRetry sends an X1 request with exponential backoff retry.
func (c *Client) sendRequestWithRetry(ctx context.Context, rootElement string, req any) error {
	return c.sendRequestWithRetryFactory(ctx, rootElement, func() any {
		c.refreshRequestMessage(req)
		return req
	})
}

// sendRequestWithRetryFactory builds each attempt immediately before sending it.
func (c *Client) sendRequestWithRetryFactory(ctx context.Context, rootElement string, request func() any) error {
	backoff := c.config.InitialBackoff
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		if attempt > 0 {
			// Wait before retry.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-c.stopChan:
				return ErrClientStopped
			case <-time.After(backoff):
			}

			// Increase backoff for next attempt.
			backoff = time.Duration(float64(backoff) * c.config.BackoffMultiplier)
			if backoff > c.config.MaxBackoff {
				backoff = c.config.MaxBackoff
			}
		}

		if err := ctx.Err(); err != nil {
			return err
		}
		if c.stopped.Load() {
			return ErrClientStopped
		}
		err := c.sendRequest(ctx, rootElement, request())
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		var admfErr *ADMFError
		if errors.As(err, &admfErr) || errors.Is(err, ErrInvalidAcknowledgment) {
			return err
		}
		lastErr = err
		logger.Debug("X1 request failed, will retry",
			"attempt", attempt+1,
			"max_retries", c.config.MaxRetries,
			"error", err,
			"backoff", backoff,
		)
	}

	return fmt.Errorf("%w: after %d retries: %v", ErrRequestFailed, c.config.MaxRetries, lastErr)
}

// sendRequest sends a single X1 request to ADMF.
func (c *Client) sendRequest(ctx context.Context, rootElement string, req any) error {
	// Marshal the request wrapped in X1Request envelope.
	xmlData, err := marshalWrappedRequest(rootElement, req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	// Create HTTP request.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.ADMFEndpoint, bytes.NewReader(xmlData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", contentTypeXML)
	httpReq.Header.Set("Accept", contentTypeXML)

	// Send request.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read response body.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, schema.MaxResponseXMLBytes+1)) // Detect an oversized acknowledgment.
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	// Check HTTP status.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP status %d: %s", resp.StatusCode, string(respBody))
	}

	if len(respBody) > schema.MaxResponseXMLBytes {
		return errors.New("X1 acknowledgment exceeds the body size limit")
	}
	if err := validateReportAcknowledgment(xmlData, respBody, rootElement); err != nil {
		if errors.Is(err, ErrADMFError) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrInvalidAcknowledgment, err)
	}
	return nil
}

// Stats returns current client statistics.
func (c *Client) Stats() ClientStats {
	if c == nil {
		return ClientStats{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stats
}

// IsConnected returns whether the client can reach ADMF.
// This is a simple check based on recent keepalive success.
func (c *Client) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.stats.LastKeepalive.IsZero() {
		return false
	}

	// Consider connected if last keepalive was within 2x the interval.
	threshold := 2 * c.config.KeepaliveInterval
	return time.Since(c.stats.LastKeepalive) < threshold
}

// Config returns the client configuration.
func (c *Client) Config() ClientConfig {
	return c.config
}

// validateQueryResponseType resolves QName values after inherited declarations
// have been made explicit. Untyped legacy responses remain supported.
func validateQueryResponseType(message rawXML, expected string) error {
	if message.XMLName.Space != "" && message.XMLName.Space != etsiX1Namespace {
		return errors.New("invalid X1 query response namespace")
	}
	typed := false
	for _, attr := range message.Attrs {
		if attr.Name.Local == "type" {
			if attr.Name.Space != schema.XSINamespace {
				return errors.New("invalid X1 query response type attribute")
			}
			typed = true
		}
	}
	if !typed {
		return nil
	}
	typ, err := schema.ResolveType(xml.StartElement{Name: message.XMLName, Attr: message.Attrs})
	if err != nil {
		return err
	}
	if typ.Space != etsiX1Namespace || typ.Local != expected && typ.Local != "ErrorResponse" {
		return errors.New("unexpected X1 query response type")
	}
	return nil
}
