package types

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

func displaySMSPart(group, text string, part uint8) *sms.Message {
	return &sms.Message{
		Status:    sms.StatusDecoded,
		Text:      text,
		Direction: sms.DirectionMO,
		To:        "+123",
		Concat:    &sms.Concatenation{Reference: 42, ReferenceBits: 8, Total: 2, Part: part},
		Assembly:  sms.AssemblyInfo{ID: group, Status: sms.AssemblyPending, Text: text},
	}
}

func TestSMSDisplayUsesSuppliedGroupIdentityBeforeCompletion(t *testing.T) {
	const scope = "one capture and subscriber pair"
	at := time.Unix(100, 0)
	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprint(scoped), func(t *testing.T) {
			var display SMSDisplayAssembler
			add, expire := display.Add, display.Expire
			if scoped {
				add = func(scope string, m *sms.Message, now time.Time) *sms.Message {
					return display.AddDomain("argument-0", scope, m, now)
				}
				expire = func(now time.Time) []*sms.Message { return display.ExpireDomain("argument-0", now) }
			}
			first := add(scope, displaySMSPart("path-a", "hel", 1), at)
			other := add(scope, displaySMSPart("path-b", "lo", 2), at)
			require.Equal(t, sms.AssemblyPending, first.Assembly.Status)
			require.Equal(t, sms.AssemblyPending, other.Assembly.Status)
			require.Equal(t, []uint8{1}, other.Assembly.Missing)
			require.NotEqual(t, first.Assembly.ID, other.Assembly.ID)
			completed := add(scope, displaySMSPart("path-a", "lo", 2), at)
			require.Equal(t, "hello", completed.Assembly.Text)
			require.Equal(t, sms.AssemblyComplete, completed.Assembly.Status)
			require.Equal(t, first.Assembly.ID, completed.Assembly.ID)

			terminal := displaySMSPart("path-a", "lo", 2)
			terminal.Assembly.Status = sms.AssemblyConflict
			terminal = add(scope, terminal, at)
			require.Equal(t, first.Assembly.ID, terminal.Assembly.ID)
			// A repeated SIP transaction can have the same legacy transaction
			// ID on both paths. Keep one record per observed assembly.
			id := SMSTransactionID(scope, "same-call-id", 1, "same-branch", completed)
			require.Equal(t, id, SMSTransactionID(scope, "same-call-id", 1, "same-branch", other))
			records := MergeSMSRecords(nil, []SMSRecord{{TransactionID: id, Message: completed}, {TransactionID: id, Message: other}})
			require.Len(t, records, 2)
			records = UpdateSuppliedSMSAssembly(records, terminal)
			require.Equal(t, sms.AssemblyConflict, records[0].Message.Assembly.Status)
			require.Equal(t, sms.AssemblyPending, records[1].Message.Assembly.Status)

			expired := expire(at.Add(smsDisplayLifetime))
			require.Len(t, expired, 1)
			require.Equal(t, other.Assembly.ID, expired[0].Assembly.ID)
			require.Equal(t, sms.AssemblyExpired, expired[0].Assembly.Status)
			require.Empty(t, display.aliases)
			require.Zero(t, display.assembler.Stats().Assemblies)
		})
	}
}

func TestSMSDisplayAssemblesOlderRecordsWithoutSuppliedIDs(t *testing.T) {
	at := time.Unix(100, 0)
	var display SMSDisplayAssembler
	first := display.Add("source", displaySMSPart("", "hel", 1), at)
	scoped := display.Add("source", displaySMSPart("assigned", "lo", 2), at)
	require.Equal(t, sms.AssemblyPending, scoped.Assembly.Status)
	require.NotEqual(t, first.Assembly.ID, scoped.Assembly.ID)
	last := display.Add("source", displaySMSPart("", "lo", 2), at)
	require.Equal(t, first.Assembly.ID, last.Assembly.ID)
	require.Equal(t, sms.AssemblyComplete, last.Assembly.Status)
	require.Equal(t, "hello", last.Assembly.Text)
}

func TestSMSDisplayBoundsTerminalAliasesWithoutEvictingActiveGroup(t *testing.T) {
	at := time.Unix(100, 0)
	var display SMSDisplayAssembler
	active := display.Add("source", displaySMSPart("active", "hel", 1), at)
	for i := 0; i < smsDisplayMaxAliases+5; i++ {
		message := displaySMSPart(fmt.Sprintf("terminal-%d", i), "part", 1)
		pending := display.Add("source", message, at)
		message.Assembly.Status = sms.AssemblyConflict
		resolved := display.Add("source", message, at)
		require.Equal(t, pending.Assembly.ID, resolved.Assembly.ID)
	}
	require.Len(t, display.aliases, smsDisplayMaxAliases)
	require.Len(t, display.retired, smsDisplayMaxAliases-1)
	require.Equal(t, 1, display.assembler.Stats().Assemblies)
	terminal := displaySMSPart("active", "lo", 2)
	terminal.Assembly.Status = sms.AssemblyComplete
	terminal.Assembly.Text = "hello"
	completed := display.Add("source", terminal, at)
	require.Equal(t, active.Assembly.ID, completed.Assembly.ID)
}

func TestSMSDisplayIgnoresLatePendingAfterProducerRetirement(t *testing.T) {
	const domain, scope = "argument 0", "same source and subscriber pair"
	at := time.Unix(100, 0)
	for _, status := range []sms.AssemblyStatus{sms.AssemblyConflict, sms.AssemblyExpired, sms.AssemblyResourceLimited} {
		t.Run(string(status), func(t *testing.T) {
			var display SMSDisplayAssembler
			original := display.AddDomain(domain, scope, displaySMSPart("retired", "first", 1), at)
			sibling := display.AddDomain(domain, scope, displaySMSPart("sibling", "hel", 1), at)
			negative := displaySMSPart("retired", "second", 2)
			negative.Assembly.Status = status
			negative.Assembly.Text = "producer preview"
			negative.Assembly.Received = []uint8{1}
			negative.Assembly.Missing = []uint8{2}
			terminal := display.AddDomain(domain, scope, negative, at.Add(time.Second))
			require.Equal(t, original.Assembly.ID, terminal.Assembly.ID)
			records := []SMSRecord{{TransactionID: "one", Message: original}, {TransactionID: "sibling", Message: sibling}}
			records = UpdateSuppliedSMSAssembly(records, terminal)
			require.Equal(t, terminal.Assembly, records[0].Message.Assembly)
			require.Equal(t, "first", records[0].Message.Text)

			late := display.AddDomain(domain, scope, displaySMSPart("retired", "late piece", 2), at.Add(2*time.Second))
			require.Nil(t, late)
			retained := MergeSMSRecords(records, []SMSRecord{{TransactionID: "late", Message: late}})
			require.Equal(t, records, UpdateSuppliedSMSAssembly(retained, late))
			require.Len(t, display.aliases, 2)
			require.Len(t, display.retired, 1)
			require.Equal(t, 1, display.assembler.Stats().Assemblies)

			repeated := display.AddDomain(domain, scope, negative, at.Add(3*time.Second))
			require.Equal(t, terminal, repeated)
			completed := display.AddDomain(domain, scope, displaySMSPart("sibling", "lo", 2), at.Add(4*time.Second))
			require.Equal(t, sibling.Assembly.ID, completed.Assembly.ID)
			require.Equal(t, "hello", completed.Assembly.Text)
			require.Equal(t, sms.AssemblyComplete, completed.Assembly.Status)
			require.Empty(t, display.ExpireDomain(domain, at.Add(smsDisplayLifetime)))
			require.Empty(t, display.aliases)
			require.Empty(t, display.retired)
		})
	}
}
