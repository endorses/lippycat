// Package smsflow joins decoded SMS with capture selection. Protocol decoding
// and multipart assembly remain in sms; this adapter owns pending output only.
package smsflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
)

// Config bounds assembly content and, only when keywords are configured,
// retained output. These are resource defaults, not performance requirements.
type Config struct {
	Keywords           []string
	Assembly           sms.Config
	MaxPendingMessages int
	MaxPendingBytes    int
	// CheckedFileIsolation is set by ordinary native file capture owners.
	CheckedFileIsolation bool `json:"-" yaml:"-" mapstructure:"-"`
	// EventMultipartSelection binds event reports to the original assembly
	// and its lifetime. Its presence is part of the native event policy.
	EventMultipartSelection bool `json:"event_multipart_selection_v1,omitempty" yaml:"-" mapstructure:"-"`
}

// Entry has already passed baseline capture selection. Current revalidates that
// authority at release. A delivery callback or Discard is called per entry.
// Callbacks execute synchronously and must not reenter processing or shutdown.
// Size accounts for packet/envelope storage captured by the callbacks; the
// controller additionally charges its retained SIP and SMS result metadata.
type Entry struct {
	// RetentionTime belongs to the bound protocol owner, independently of packet
	// time. Replay callers preserve the record mark across asynchronous parsing.
	RetentionTime      time.Time
	RetentionTimeKnown bool
	Result             pipeline.SIPResult
	Size               int
	Current            func() bool
	MultipartOutput    *MultipartOutput
	Deliver            func(pipeline.SIPResult) error
	// DeliverContext receives the context of the operation releasing this
	// entry, including a segment retained during an earlier replay drain.
	DeliverContext func(context.Context, pipeline.SIPResult) error
	Discard        func()
}

type queuedEntry struct {
	Entry
	sequence uint64
	lease    *sipretention.Lease
}
type decision struct {
	entriesLease             *sipretention.Lease
	lease                    *sipretention.Lease
	deadline                 time.Time
	fingerprint              [32]byte
	known, allowed, rejected bool
	group, reference         string
	eventParentTransaction   string
	entries                  []queuedEntry
	responseFingerprint      [32]byte
	responseSeen             bool
	multipartContributor     bool
	multipartGroup           *MultipartGroup
}
type referenceDecision struct {
	lease       *sipretention.Lease
	start       time.Time
	transaction string
	ambiguous   bool
}

// Stats contains only counters and resource accounting, never message text.
type Stats struct {
	PendingMessages, PendingBytes, Transactions    int
	Rejected, Expired, ResourceLimited, Duplicates uint64
}

// Controller serializes bounded keyword decisions and output release. In
// disabled mode it assembles text but never buffers or suppresses output.
type Controller struct {
	observationClock *observationclock.Clock
	publicationMu    sync.Mutex
	mu               sync.Mutex
	retention        *sipretention.Owner
	baseRetention    *sipretention.Lease
	indexRetention   [4]*sipretention.Lease
	indexCapacity    [4]int
	retentionErr     error
	used             bool
	controlLeases    map[string]*sipretention.Lease
	config           Config
	matcher          *sms.Matcher
	assembler        *sms.Assembler
	transactions     map[string]*decision
	references       map[string]referenceDecision
	controls         map[string][]string
	stats            Stats
	sequence         uint64
	closed           bool
	done             chan struct{}
}

// New constructs a controller. Empty keywords allocate no transaction cache.
func New(config Config) (*Controller, error) {
	matcher, err := sms.NewMatcher(config.Keywords)
	if err != nil {
		return nil, err
	}
	if config.MaxPendingMessages <= 0 {
		config.MaxPendingMessages = 4096
	}
	if config.MaxPendingBytes <= 0 {
		config.MaxPendingBytes = 16 << 20
	}
	if config.Assembly.Lifetime <= 0 {
		config.Assembly.Lifetime = 5 * time.Minute
	}
	c := &Controller{config: config, matcher: matcher, assembler: sms.NewAssembler(config.Assembly), done: make(chan struct{})}
	if matcher.Enabled() {
		c.transactions = make(map[string]*decision)
		c.references = make(map[string]referenceDecision)
		c.controls = make(map[string][]string)
		c.controlLeases = make(map[string]*sipretention.Lease)
	}
	return c, nil
}

// Enabled reports whether SMS keyword selection is configured.
func (c *Controller) Enabled() bool { return c != nil && c.matcher.Enabled() }

func hashStrings(fields ...string) string {
	var encoded []byte
	for _, field := range fields {
		encoded = strconv.AppendQuote(encoded, field)
		encoded = append(encoded, '|')
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// Scope binds assembly and decision state to the producer/capture and SIP
// subscriber pair. It deliberately excludes Call-ID and transport endpoints.
// Invalid file context returns an empty key, which Process refuses.
func Scope(r pipeline.SIPResult) string {
	var source pipeline.SourceProvenance
	if r.Packet != nil {
		source = r.Packet.Source
	}
	parties := []string{sharedsip.URI(r.From), sharedsip.URI(r.To)}
	if r.FromURI != "" {
		parties[0] = r.FromURI
	}
	if r.ToURI != "" {
		parties[1] = r.ToURI
	}
	sort.Strings(parties)
	if source.ObservationScope.InputFile() != "" {
		// A known observation domain does not erase physical file identity. The
		// same subscriber/reference in another argument, section or interface
		// cannot supply a missing multipart segment or transaction decision.
		key, err := observationscope.FileCorrelationKey(source.ObservationScope)
		if err != nil {
			return ""
		}
		if source.NativeCallDomainKnown {
			key, err = observationscope.FileCorrelationDomainKey(key, source.NativeCallDomain)
			if err != nil {
				return ""
			}
		}
		return hashStrings("sms-file-v1", source.NodeID, source.ProducerSessionID, source.CaptureEpoch, key, strconv.FormatUint(source.CapturePolicyGeneration, 10), parties[0], parties[1])
	}
	if source.Kind == pipeline.SourceLiveCapture && source.ObservationScope.Available() {
		key, err := captureadapter.LiveCorrelationKey(r.Packet)
		if err != nil || key == "" {
			return ""
		}
		return hashStrings("sms-live-v1", key, strconv.FormatUint(source.CapturePolicyGeneration, 10), parties[0], parties[1])
	}
	iface := source.InterfaceName
	input := source.InputFile
	interfaceIndex, argumentIndex := source.InterfaceIndex, source.ArgumentIndex
	if source.ObservationDomainKnown && input == "" {
		iface = ""
		input = ""
		interfaceIndex, argumentIndex = 0, 0
	}
	return hashStrings(source.NodeID, source.ProducerSessionID, source.CaptureEpoch, iface, input, strconv.FormatUint(uint64(interfaceIndex), 10), strconv.FormatUint(uint64(argumentIndex), 10), strconv.FormatUint(uint64(source.ObservationDomain), 10), strconv.FormatBool(source.ObservationDomainKnown), strconv.FormatUint(source.CapturePolicyGeneration, 10), parties[0], parties[1])
}

func (c *Controller) checkedFilePath(r pipeline.SIPResult) observationscope.Scope {
	if c.config.CheckedFileIsolation && r.Packet != nil && r.Packet.Source.Kind == pipeline.SourcePCAPReplay && r.Packet.Source.ObservationScope.InputFile() != "" {
		return r.Packet.Source.NativeEncapsulationScope
	}
	return observationscope.Scope{}
}

// The TPDU contains the other SMS party only. A shared service centre and a
// short concatenation reference cannot identify an otherwise unknown mobile
// subscriber. Missing subscriber routing identity therefore prevents joining.
func assemblyScope(scope string, r pipeline.SIPResult) string {
	if r.SMS == nil {
		return scope
	}
	from, to := r.FromURI, r.ToURI
	if from == "" {
		from = sharedsip.URI(r.From)
	}
	if to == "" {
		to = sharedsip.URI(r.To)
	}
	if r.SMS.Direction == sms.DirectionMO && from == "" {
		return ""
	}
	if r.SMS.Direction == sms.DirectionMT && to == "" {
		return ""
	}
	if r.SMS.Direction != sms.DirectionMO && r.SMS.Direction != sms.DirectionMT {
		return ""
	}
	return scope
}

func transaction(scope string, r pipeline.SIPResult) string {
	from := r.FromURI
	if from == "" {
		from = sharedsip.URI(r.From)
	}
	return hashStrings(scope, r.CallID, strconv.FormatUint(r.CSeqNumber, 10), r.ViaBranch, from, r.FromTag)
}

func reference(scope string, m *sms.Message, control bool) string {
	direction := m.Direction
	if control {
		switch m.RPType {
		case 2, 4:
			direction = sms.DirectionMT
		case 3, 5:
			direction = sms.DirectionMO
		default:
			return "" // Status reports and SMMA are not acknowledgements of text.
		}
	}
	return hashStrings(scope, string(direction), strconv.Itoa(int(m.Reference)))
}

// contentFingerprint excludes assembly progress, which may legitimately change
// between upstream observations of the same original SIP transaction.
func contentFingerprint(r pipeline.SIPResult) [32]byte {
	if len(r.Body) > 0 {
		return sha256.Sum256(r.Body)
	}
	if r.SMS == nil {
		return sha256.Sum256([]byte(r.ContentType))
	}
	m := r.SMS
	fields := []string{m.Text, string(m.Status), string(m.Encoding), string(m.Direction), strconv.Itoa(int(m.RPType)), strconv.Itoa(int(m.TPType)), strconv.Itoa(int(m.Reference)), strconv.Itoa(int(m.DCS)), strconv.Itoa(int(m.PID)), m.From, m.To, string(m.Header)}
	if m.Concat != nil {
		fields = append(fields, "concat", strconv.Itoa(int(m.Concat.Reference)), strconv.Itoa(int(m.Concat.ReferenceBits)), strconv.Itoa(int(m.Concat.Total)), strconv.Itoa(int(m.Concat.Part)))
	}
	return sha256.Sum256([]byte(hashStrings(fields...)))
}

// Process returns true if at least one output was delivered now. Pending and
// rejected SMS return false without an error; counters distinguish those cases.
func (c *Controller) Process(entry Entry) (forwarded bool, err error) {
	return c.process(entry, nil)
}

// ProcessDetached publishes selected output without the assembly mutex. The
// releasing operation owns each contributor through its synchronous callback.
func (c *Controller) ProcessDetached(ctx context.Context, entry Entry) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return c.process(entry, ctx)
}

func (c *Controller) process(entry Entry, detached context.Context) (forwarded bool, err error) {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if detached != nil && detached.Err() != nil {
		discard(entry)
		return false, detached.Err()
	}
	if c.closed {
		discard(entry)
		return false, nil
	}
	scope := Scope(entry.Result)
	if scope == "" {
		discard(entry)
		return false, fmt.Errorf("SMS file correlation: %w", observationscope.ErrInvalidScope)
	}
	c.used = true
	c.retentionErr = nil
	now := entry.Result.Timestamp
	if c.observationClock != nil {
		if !entry.RetentionTimeKnown {
			discard(entry)
			return false, ErrRetentionTimeUnavailable
		}
		high := c.observationClock.Now()
		c.expire(high)
		now = entry.RetentionTime
		// A late callback cannot acquire a fresh lifetime at the reader's newer
		// high-water. Its original admission time remains authoritative.
		if now.After(high) {
			discard(entry)
			return false, ErrRetentionTimeAhead
		}
		if !high.Before(now.Add(c.config.Assembly.Lifetime)) {
			c.stats.Expired++
			discard(entry)
			return false, nil
		}
	} else {
		if now.IsZero() {
			now = time.Now()
		}
		c.expire(now)
	}
	path := c.checkedFilePath(entry.Result)
	workspace, reserveErr := c.processWorkspace(entry.Result, path)
	if reserveErr != nil {
		c.stats.ResourceLimited++
		discard(entry)
		return false, reserveErr
	}
	defer workspace.Release()
	defer func() {
		if c.retentionErr != nil {
			err = errors.Join(err, c.retentionErr)
		}
	}()
	var pathDigest [sha256.Size]byte
	decisionScope := scope
	if path.Available() {
		if err := captureadapter.ValidateNativeEncapsulationScope(path); err != nil {
			discard(entry)
			return false, fmt.Errorf("SMS checked file path: %w", err)
		}
		pathDigest = sha256.Sum256([]byte(path.LocalKey()))
		decisionScope = hashStrings("sms-file-path-v1", scope, string(pathDigest[:]))
	}
	var assemblyLease *sipretention.Lease
	defer func() { assemblyLease.Release() }()
	r := entry.Result
	if r.Method == "MESSAGE" && r.SMS == nil && sms.IsSMS(r.ContentType) {
		decoded, err := sms.Decode(r.Body)
		if err != nil && decoded == nil {
			decoded = &sms.Message{Status: sms.StatusMalformed}
		}
		r.SMS = decoded
	}
	if !c.matcher.Enabled() {
		if r.SMS != nil {
			r.SMS, assemblyLease, err = c.assembler.AddRetainedQualified(assemblyScope(scope, r), pathDigest, r.SMS, now)
			if err != nil {
				discard(entry)
				return false, err
			}
		}
		entry.Result = r
		return c.publish(detached, entry)
	}
	if r.Method != "MESSAGE" && r.CSeqMethod != "MESSAGE" {
		return c.publish(detached, entry)
	}
	key := transaction(decisionScope, r)
	d := c.transactions[key]
	// Pager-mode requests are outside the predicate, including when the decision
	// cache is full. They still resolve an already retained response-first entry.
	if r.Method == "MESSAGE" && r.SMS == nil {
		if d == nil {
			d = c.newDecision(key, now)
		}
		if d == nil {
			if c.retentionErr != nil {
				discard(entry)
				return false, c.retentionErr
			}
			return c.publish(detached, entry)
		}
		if d.known && d.fingerprint != contentFingerprint(r) {
			c.rejectGroup(d)
			discard(entry)
			return false, nil
		}
		d.known, d.allowed, d.fingerprint = true, true, contentFingerprint(r)
		forwarded, err := c.release(detached, []*decision{d}, nil)
		ok, next := c.publish(detached, entry)
		return forwarded || ok, errors.Join(err, next)
	}
	if d == nil {
		d = c.newDecision(key, now)
		if d == nil {
			c.stats.ResourceLimited++
			discard(entry)
			return false, nil
		}
	}
	if r.Method != "MESSAGE" {
		entry.Result = r
		return c.response(detached, d, entry)
	}
	if d.rejected {
		discard(entry)
		return false, nil
	}
	fingerprint := contentFingerprint(r)
	if d.known {
		if d.fingerprint != fingerprint {
			c.rejectGroup(d)
			discard(entry)
			return false, nil
		}
		c.stats.Duplicates++
		discard(entry)
		return false, nil
	}
	d.known, d.fingerprint = true, fingerprint
	// A supplied full assembly cannot prove that this capture policy admitted all
	// contributors. Enabled filtering assembles only locally eligible messages.
	suppliedStatus := r.SMS.Assembly.Status
	inputSMS := *r.SMS
	inputSMS.Assembly = sms.AssemblyInfo{}
	r.SMS, assemblyLease, err = c.assembler.AddRetainedQualified(assemblyScope(scope, r), pathDigest, &inputSMS, now)
	if err != nil {
		c.rejectGroup(d)
		discard(entry)
		return false, err
	}
	if suppliedStatus == sms.AssemblyConflict || suppliedStatus == sms.AssemblyExpired || suppliedStatus == sms.AssemblyResourceLimited {
		r.SMS.Assembly.Status = suppliedStatus
	}
	d.group = strings.Clone(r.SMS.Assembly.ID)
	entry.Result = r
	if !c.retain(d, entry) {
		c.rejectGroup(d)
		return false, nil
	}
	if r.SMS.Status == sms.StatusControl {
		return c.control(detached, decisionScope, key, d, r.SMS)
	}
	if r.SMS.Status != sms.StatusDecoded {
		c.rejectGroup(d)
		return false, nil
	}
	d.reference = reference(decisionScope, r.SMS, false)
	c.registerReference(d.reference, key, now)
	if c.retentionErr != nil {
		c.rejectGroup(d)
		return false, c.retentionErr
	}
	if r.SMS.Concat != nil && r.SMS.Assembly.Status == sms.AssemblyPending {
		return false, nil
	}
	group := c.group(d)
	matchLease, matchErr := c.matchWorkspace(r.SMS)
	if matchErr != nil {
		c.stats.ResourceLimited++
		c.rejectGroup(d)
		return false, matchErr
	}
	allowed := c.matcher.Match(r.SMS)
	matchLease.Release()
	for _, candidate := range group {
		if candidate.rejected {
			allowed = false
		}
	}
	if !allowed {
		for _, candidate := range group {
			c.reject(candidate)
		}
		c.rejectControls(group)
		return false, nil
	}
	// Collect associated controls before authority validation or any delivery.
	all := append([]*decision(nil), group...)
	for _, candidate := range group {
		all = append(all, c.associatedControls(candidate)...)
	}
	if !c.current(all) {
		for _, candidate := range all {
			c.reject(candidate)
		}
		return false, nil
	}
	// An RP report can have its own SIP transaction and no assembly ID.
	// Carry the earliest contributing deadline into every dependent decision,
	// including reports already queued when the multipart match completes.
	if c.config.EventMultipartSelection && d.group != "" {
		deadline := d.deadline
		for _, part := range group {
			if part.deadline.Before(deadline) {
				deadline = part.deadline
			}
		}
		for _, candidate := range all {
			candidate.expireBy(deadline)
		}
		for _, report := range all[len(group):] {
			report.bindEventParent(c.references[report.reference])
		}
	}
	for _, candidate := range all {
		candidate.allowed = true
	}
	return c.release(detached, all, &r.SMS.Assembly)
}

// A report has no assembly ID. Its decision's existing backing allowance
// therefore covers this fixed-length transaction key in place of that ID.
// The original parent cannot be replaced before the report's shared deadline.
func (d *decision) bindEventParent(parent referenceDecision) {
	d.eventParentTransaction = strings.Clone(parent.transaction)
}

func (d *decision) expireBy(deadline time.Time) {
	if deadline.Before(d.deadline) {
		d.deadline = deadline
	}
}

func (c *Controller) newDecision(key string, now time.Time) *decision {
	if len(c.transactions) >= c.config.MaxPendingMessages {
		return nil
	}
	if !c.ensureIndex(0, len(c.transactions)+1) {
		return nil
	}
	lease := c.claim(0, uint64(unsafe.Sizeof(decision{}))+uint64(len(key))+3*64+4*uint64(unsafe.Sizeof("")))
	if c.retentionErr != nil {
		return nil
	}
	d := &decision{deadline: now.Add(c.config.Assembly.Lifetime), lease: lease}
	c.transactions[strings.Clone(key)] = d
	return d
}

func (c *Controller) group(d *decision) []*decision {
	if d.group == "" {
		return []*decision{d}
	}
	var group []*decision
	for _, candidate := range c.transactions {
		if candidate.group == d.group {
			group = append(group, candidate)
		}
	}
	return group
}
func (c *Controller) rejectGroup(d *decision) {
	group := c.group(d)
	for _, candidate := range group {
		c.reject(candidate)
	}
	c.rejectControls(group)
}

func (c *Controller) registerReference(rk, key string, now time.Time) {
	old, exists := c.references[rk]
	if !exists {
		if !c.ensureIndex(1, len(c.references)+1) {
			return
		}
		lease := c.claim(0, uint64(unsafe.Sizeof(referenceDecision{}))+uint64(len(rk)+len(key)))
		if c.retentionErr != nil {
			return
		}
		c.references[strings.Clone(rk)] = referenceDecision{start: now, transaction: strings.Clone(key), lease: lease}
		return
	}
	if old.transaction == key && !old.ambiguous {
		return
	}
	old.ambiguous = true
	c.references[rk] = old
	for _, controlKey := range c.controls[rk] {
		if control := c.transactions[controlKey]; control != nil {
			c.reject(control)
		}
	}
	c.dropControl(rk)
}

func (c *Controller) associatedControls(d *decision) []*decision {
	if d.reference == "" {
		return nil
	}
	ref, ok := c.references[d.reference]
	if !ok || ref.ambiguous {
		return nil
	}
	var controls []*decision
	for _, key := range c.controls[d.reference] {
		if control := c.transactions[key]; control != nil && !control.rejected {
			controls = append(controls, control)
		}
	}
	c.dropControl(d.reference)
	return controls
}
func (c *Controller) rejectControls(group []*decision) {
	for _, d := range group {
		for _, control := range c.associatedControls(d) {
			c.reject(control)
		}
	}
}

func (c *Controller) control(detached context.Context, scope, key string, d *decision, m *sms.Message) (bool, error) {
	rk := reference(scope, m, true)
	if rk == "" {
		c.reject(d)
		return false, nil
	}
	d.reference = rk
	if ref, ok := c.references[rk]; ok {
		if ref.ambiguous {
			c.reject(d)
			return false, nil
		}
		if parent := c.transactions[ref.transaction]; parent != nil {
			if parent.rejected {
				c.reject(d)
				return false, nil
			}
			if parent.allowed {
				if c.config.EventMultipartSelection && parent.group != "" {
					d.expireBy(parent.deadline)
					d.bindEventParent(ref)
				}
				if g := parent.multipartGroup; g != nil {
					ok, err := g.retainCurrent(1)
					if !ok {
						if err != nil {
							c.stats.ResourceLimited++
						}
						c.reject(d)
						return false, err
					}
					d.multipartGroup = g
				}
				d.allowed = true
				return c.release(detached, []*decision{d}, nil)
			}
		}
	}
	if !c.ensureIndex(2, len(c.controls)+1) || !c.ensureIndex(3, len(c.controlLeases)+1) {
		c.reject(d)
		return false, c.retentionErr
	}
	old := c.controls[rk]
	oldText := uint64(0)
	for _, v := range old {
		if !addCost(&oldText, uint64(len(v))) {
			c.retentionErr = sipretention.ErrTooLarge
			c.reject(d)
			return false, c.retentionErr
		}
	}
	lease := c.claim(0, uint64(len(rk))+uint64(unsafe.Sizeof([]string(nil)))+uint64(len(old)+1)*uint64(unsafe.Sizeof(""))+2*8*uint64(unsafe.Sizeof(uintptr(0)))+uint64(len(key))+oldText)
	if c.retentionErr != nil {
		c.reject(d)
		return false, c.retentionErr
	}
	next := make([]string, len(old)+1)
	for i, v := range old {
		next[i] = strings.Clone(v)
	}
	next[len(old)] = strings.Clone(key)
	previous := c.controlLeases[rk]
	c.controls[strings.Clone(rk)] = next
	c.controlLeases[rk] = lease
	previous.Release()
	return false, nil
}

func (c *Controller) response(detached context.Context, d *decision, e Entry) (bool, error) {
	if d.eventParentTransaction != "" && d.allowed {
		// A later conflict rejects every contributor but does not rewrite
		// observations already published into the connection event.
		parent := c.transactions[d.eventParentTransaction]
		if parent == nil || !parent.allowed || parent.rejected {
			c.reject(d)
		}
	}
	if d.rejected {
		discard(e)
		return false, nil
	}
	fingerprint := sha256.Sum256([]byte(hashStrings(strconv.Itoa(e.Result.ResponseCode), string(e.Result.Body))))
	if d.responseSeen && d.responseFingerprint == fingerprint {
		c.stats.Duplicates++
		discard(e)
		return false, nil
	}
	// Also deduplicate interleaved provisional/final retransmissions still pending.
	for _, pending := range d.entries {
		if pending.Result.Method != "MESSAGE" && pending.Result.ResponseCode == e.Result.ResponseCode && string(pending.Result.Body) == string(e.Result.Body) {
			c.stats.Duplicates++
			discard(e)
			return false, nil
		}
	}
	if d.allowed {
		if g := d.multipartGroup; g != nil {
			if e.MultipartOutput == nil || e.MultipartOutput.Bind == nil {
				discard(e)
				return false, errMissingMultipartOutput
			}
			ok, err := g.retainCurrent(1)
			if !ok {
				if err != nil {
					c.stats.ResourceLimited++
				}
				discard(e)
				return false, err
			}
			e.MultipartOutput.Bind(g)
		}
		d.responseSeen, d.responseFingerprint = true, fingerprint
		return c.publish(detached, e)
	}
	d.responseSeen, d.responseFingerprint = true, fingerprint
	if !c.retain(d, e) {
		c.rejectGroup(d)
	}
	return false, nil
}

func resultBytes(r pipeline.SIPResult) int {
	// All variable-size fields retained by the controller are charged as well as
	// fixed result/map/slice storage. Packet bytes are charged by Entry.Size.
	size := 512 + len(r.Body) + len(r.SDP)
	for _, s := range []string{r.CallID, r.Method, r.CSeqMethod, r.ViaBranch, r.From, r.To, r.FromUser, r.ToUser, r.FromURI, r.ToURI, r.FromTag, r.ToTag, r.PAssertedIdentity, r.ContentType, r.SourceIP, r.DestinationIP} {
		size += len(s)
	}
	for key, value := range r.Headers {
		size += 64 + len(key) + len(value)
	}
	for _, id := range r.MatchedFilterIDs {
		size += 16 + len(id)
	}
	for _, observation := range r.Lifecycle {
		size += 64 + len(observation.Reason)
	}
	if r.SMS != nil {
		m := r.SMS
		size += 256 + len(m.Text) + len(m.Header) + len(m.From) + len(m.To) + len(m.Status) + len(m.Encoding) + len(m.Direction) + len(m.Assembly.ID) + len(m.Assembly.Status) + len(m.Assembly.Text) + len(m.Assembly.Received) + len(m.Assembly.Missing)
	}
	return size
}

func (c *Controller) retain(d *decision, e Entry) bool {
	if e.Size < 0 {
		e.Size = 0
	}
	metadata := resultBytes(e.Result)
	if c.stats.PendingMessages >= c.config.MaxPendingMessages || metadata > c.config.MaxPendingBytes-c.stats.PendingBytes || e.Size > c.config.MaxPendingBytes-c.stats.PendingBytes-metadata {
		c.stats.ResourceLimited++
		c.reject(d)
		discard(e)
		return false
	}
	e.Size += metadata
	p, b, err := ownedResultCost(e.Result)
	if err != nil {
		c.retentionErr = err
		c.stats.ResourceLimited++
		discard(e)
		return false
	}
	vectorCost, representable := mulCost(uint64(len(d.entries))+1, uint64(unsafe.Sizeof(queuedEntry{})))
	if !representable {
		c.retentionErr = sipretention.ErrTooLarge
		discard(e)
		return false
	}
	vectorLease := c.claim(0, vectorCost)
	if c.retentionErr != nil {
		discard(e)
		return false
	}
	lease := c.claim(p, b)
	if c.retentionErr != nil {
		vectorLease.Release()
		discard(e)
		return false
	}
	e.Result = cloneResult(e.Result)
	c.sequence++
	next := make([]queuedEntry, len(d.entries)+1)
	copy(next, d.entries)
	next[len(d.entries)] = queuedEntry{Entry: e, sequence: c.sequence, lease: lease}
	clear(d.entries)
	d.entries = next
	oldVector := d.entriesLease
	d.entriesLease = vectorLease
	oldVector.Release()
	c.stats.PendingMessages++
	c.stats.PendingBytes += e.Size
	return true
}

func (c *Controller) current(decisions []*decision) bool {
	for _, d := range decisions {
		if d.rejected {
			return false
		}
		for _, e := range d.entries {
			if e.Current != nil && !e.Current() {
				return false
			}
		}
	}
	return true
}

// A later dependent that cannot be queued must not retire an already
// published transaction whose own contributor evidence remains current.
func (c *Controller) rejectPending(decisions []*decision) {
	for _, d := range decisions {
		if len(d.entries) > 0 {
			c.reject(d)
		}
	}
}

func (c *Controller) release(detached context.Context, decisions []*decision, assembly *sms.AssemblyInfo) (bool, error) {
	if !c.current(decisions) {
		c.rejectPending(decisions)
		return false, nil
	}
	count := 0
	for _, d := range decisions {
		count += len(d.entries)
	}
	if count == 0 {
		return false, nil
	}
	var workspace *sipretention.Lease
	if detached != nil {
		size, representable := mulCost(uint64(count), uint64(unsafe.Sizeof(queuedEntry{})))
		if !representable {
			c.retentionErr = sipretention.ErrTooLarge
		} else {
			workspace = c.claim(0, size)
		}
		if c.retentionErr != nil {
			c.rejectPending(decisions)
			return false, c.retentionErr
		}
		defer workspace.Release()
	}
	if ok, err := c.bindDecisionOutputs(decisions, count, assembly); !ok {
		if err != nil {
			c.stats.ResourceLimited++
		}
		c.rejectPending(decisions)
		return false, err
	}
	entries := make([]queuedEntry, 0, count)
	for _, d := range decisions {
		entries = append(entries, d.entries...)
		clear(d.entries)
		d.entries = nil
		d.entriesLease.Release()
		d.entriesLease = nil
	}
	fileOrder := detached != nil && hasOriginalOrder(entries)
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if fileOrder {
			x, y := a.Result.Packet.Source.PacketProvenance, b.Result.Packet.Source.PacketProvenance
			if x.LogicalSequence == y.LogicalSequence {
				return a.sequence < b.sequence
			}
			return x.LogicalSequence < y.LogicalSequence
		}
		if a.Result.Timestamp.Equal(b.Result.Timestamp) {
			return a.sequence < b.sequence
		}
		return a.Result.Timestamp.Before(b.Result.Timestamp)
	})
	for i := range entries {
		c.account(entries[i].Entry)
	}
	if detached != nil {
		c.mu.Unlock()
		defer c.mu.Lock()
	}
	var err error
	forwarded := false
	for i := range entries {
		e := entries[i]
		entries[i] = queuedEntry{}
		if assembly != nil && e.Result.SMS != nil && e.Result.SMS.Status == sms.StatusDecoded {
			e.Result.SMS.Assembly = *assembly
		}
		ok, next := deliver(detached, e.Entry)
		forwarded = forwarded || ok
		err = errors.Join(err, next)
		lease := e.lease
		e = queuedEntry{}
		lease.Release()
	}
	return forwarded, err
}

func hasOriginalOrder(entries []queuedEntry) bool {
	var first observationscope.Scope
	for i, entry := range entries {
		packet := entry.Result.Packet
		if packet == nil || packet.Source.PacketProvenance == nil {
			return false
		}
		scope, provenance := packet.Source.ObservationScope, packet.Source.PacketProvenance
		argument, known := scope.FileArgumentIndex()
		if !known || scope.CaptureEpoch() == "" || scope.InputFile() == "" ||
			provenance.SourcePath != scope.InputFile() || provenance.SourceIndex != argument || provenance.LogicalSequence != packet.Source.LogicalSequence {
			return false
		}
		if i == 0 {
			first = scope
			continue
		}
		firstArgument, _ := first.FileArgumentIndex()
		if scope.NodeID() != first.NodeID() || scope.ProducerSessionID() != first.ProducerSessionID() ||
			scope.CaptureEpoch() != first.CaptureEpoch() || scope.InputFile() != first.InputFile() || argument != firstArgument {
			return false
		}
	}
	return true
}
func (c *Controller) account(e Entry) { c.stats.PendingMessages--; c.stats.PendingBytes -= e.Size }
func (c *Controller) reject(d *decision) {
	if d.multipartGroup != nil {
		if d.multipartContributor {
			d.multipartGroup.withdrawn.Store(true)
		}
		d.multipartGroup.Release()
		d.multipartGroup = nil
	}
	if !d.rejected {
		c.stats.Rejected++
	}
	d.rejected = true
	d.allowed = false
	for i := range d.entries {
		e := d.entries[i]
		d.entries[i] = queuedEntry{}
		c.account(e.Entry)
		discard(e.Entry)
		lease := e.lease
		e = queuedEntry{}
		lease.Release()
	}
	d.entries = nil
	d.entriesLease.Release()
	d.entriesLease = nil
}
func (c *Controller) publish(detached context.Context, e Entry) (bool, error) {
	if detached != nil {
		c.mu.Unlock()
		defer c.mu.Lock()
	}
	return deliver(detached, e)
}

func deliver(detached context.Context, e Entry) (bool, error) {
	if detached != nil && detached.Err() != nil {
		discard(e)
		return false, detached.Err()
	}
	if e.Current != nil && !e.Current() {
		discard(e)
		return false, nil
	}
	if detached != nil && e.DeliverContext != nil {
		return true, e.DeliverContext(detached, e.Result)
	}
	if e.Deliver == nil {
		discard(e)
		return false, fmt.Errorf("SMS output callback missing")
	}
	return true, e.Deliver(e.Result)
}
func discard(e Entry) {
	if e.Discard != nil {
		e.Discard()
	}
}

func (c *Controller) expire(now time.Time) {
	c.assembler.ExpireDiscard(now)
	for key, d := range c.transactions {
		deadline := d.deadline
		if g := d.multipartGroup; g != nil && g.deadline.Before(deadline) {
			deadline = g.deadline
		}
		if now.Before(deadline) {
			continue
		}
		c.reject(d)
		for _, candidate := range c.transactions {
			if d.group != "" && candidate.group == d.group {
				c.reject(candidate)
			}
		}
		for _, candidate := range c.transactions {
			if candidate.rejected && candidate.reference != "" {
				ref, ok := c.references[candidate.reference]
				if ok && !ref.ambiguous {
					for _, controlKey := range c.controls[candidate.reference] {
						if control := c.transactions[controlKey]; control != nil {
							c.reject(control)
						}
					}
					c.dropControl(candidate.reference)
				}
			}
		}
		if d.group != "" {
			c.assembler.Forget(d.group)
		}
		delete(c.transactions, key)
		d.lease.Release()
		c.stats.Expired++
	}
	for key, ref := range c.references {
		if !now.Before(ref.start.Add(c.config.Assembly.Lifetime)) {
			delete(c.references, key)
			ref.lease.Release()
		}
	}
	for key, txs := range c.controls {
		live := txs[:0]
		for _, tx := range txs {
			if c.transactions[tx] != nil {
				live = append(live, tx)
			}
		}
		if len(live) == 0 {
			c.dropControl(key)
		} else {
			c.controls[key] = live
		}
	}
}

// Expire drops retained output and decisions using the supplied observation clock.
func (c *Controller) Expire(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used = true
	if c.observationClock != nil {
		now = c.observationClock.Advance(now)
	}
	c.expire(now)
}

// ErrRetentionTimeUnavailable rejects an asynchronous entry without its original
// admission clock mark; the current clock cannot safely reconstruct that value.
var ErrRetentionTimeUnavailable = errors.New("SMS entry retention time is unavailable")

// ErrRetentionTimeAhead reports an admission mark whose protocol owner has not
// advanced yet. It is an ordering error, not an expired SMS observation.
var ErrRetentionTimeAhead = errors.New("SMS entry retention time is ahead of protocol progress")

// SetObservationClock binds a capture owner before processing starts. A startup
// override may replace an unused binding; no clock can change after use.
// Result timestamps and Current authorization checks retain their own clocks.
func (c *Controller) SetObservationClock(clock *observationclock.Clock) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if clock == nil || c.used || c.closed {
		return errors.New("SMS observation clock must be configured before use")
	}
	c.observationClock = clock
	return nil
}

// ExpireCurrent samples retention progress without advancing replay from a live
// timer. Explicit source progress remains the capture owner's responsibility.
func (c *Controller) ExpireCurrent() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used = true
	var now time.Time
	if c.observationClock != nil {
		now = c.observationClock.Now()
	} else {
		now = time.Now()
	}
	c.expire(now)
}

// Stats returns a content-free snapshot.
func (c *Controller) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Transactions = len(c.transactions)
	return s
}

// Close releases pending output and prevents later processing.
func (c *Controller) Close() { c.close(false) }

// Drain releases pending parser state after the last input. A completed
// product already with its consumer keeps its original proof and deadline.
func (c *Controller) Drain() { c.close(true) }

func (c *Controller) close(drain bool) {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	close(c.done)
	c.clear(drain)
	c.baseRetention.Release()
	c.baseRetention = nil
	c.assembler.Close()
}
func (c *Controller) clear(drain bool) {
	for key, d := range c.transactions {
		if drain {
			d.multipartContributor = false
		}
		c.reject(d)
		delete(c.transactions, key)
		d.lease.Release()
	}
	for _, ref := range c.references {
		ref.lease.Release()
	}
	clear(c.references)
	clear(c.controls)
	for key, l := range c.controlLeases {
		l.Release()
		delete(c.controlLeases, key)
	}
	c.clearIndexes()
}

// Reset drops pending output and assembly state at capture replacement or policy
// generation change. It does not reopen a closed controller.
func (c *Controller) Reset() {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used = true
	c.clear(false)
	c.assembler.Reset()
}

// Run expires idle live-capture state. Offline callers supply their capture clock
// through Process and Expire instead. Close also stops Run when the runtime
// finishes before its caller's context is canceled.
func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-ticker.C:
			c.ExpireCurrent()
		}
	}
}

func (c *Controller) dropControl(key string) {
	delete(c.controls, key)
	c.controlLeases[key].Release()
	delete(c.controlLeases, key)
}
