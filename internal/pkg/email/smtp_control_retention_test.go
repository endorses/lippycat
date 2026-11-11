package email

import (
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type controlBudgetFixture struct {
	mu                      sync.Mutex
	limit, used, peak       uint64
	refused, workspaceCalls int
	lastRefused             string
}

func (b *controlBudgetFixture) ReserveSMTPControl(n uint64, kind string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.limit-b.used {
		b.refused++
		b.lastRefused = kind
		return false
	}
	b.used += n
	b.peak = max(b.peak, b.used)
	if kind == "workspace" {
		b.workspaceCalls++
	}
	return true
}
func (b *controlBudgetFixture) ReleaseSMTPControl(n uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.used {
		panic("control budget test release mismatch")
	}
	b.used -= n
}

type controlBorrowedSG struct{ smtpStateSG }

func (controlBorrowedSG) Fetch(int) []byte {
	panic("borrowed SMTP control must not fetch a second payload")
}

func retainedControl(t *testing.T, budget *controlBudgetFixture) *SMTPControl {
	t.Helper()
	control, ok := NewSMTPControlRetained(1<<20, false, budget)
	require.True(t, ok)
	require.NotNil(t, control)
	t.Cleanup(control.Close)
	return control
}
func borrowedControl(t *testing.T, c *SMTPControl, server bool, text string) {
	t.Helper()
	payload := []byte(text)
	require.True(t, c.ObservePayloadWithBudget(controlBorrowedSG{smtpStateSG{data: payload, server: server}}, payload, 1<<20))
}

func TestSMTPControlRetainedDescriptorRefusalHasNoPartialOwner(t *testing.T) {
	budget := &controlBudgetFixture{limit: smtpControlDescriptorBytes - 1}
	control, ok := NewSMTPControlRetained(1<<20, false, budget)
	require.False(t, ok)
	require.Nil(t, control)
	require.Zero(t, budget.used)
	require.Zero(t, budget.peak)
	require.Equal(t, "metadata", budget.lastRefused)
	control, ok = NewSMTPControlRetained(1<<20, false, nil)
	require.False(t, ok)
	require.Nil(t, control)
}

func TestSMTPControlRetainedUsesActualLineScratchAndReusesDecisionStorage(t *testing.T) {
	budget := &controlBudgetFixture{limit: 64 << 10}
	c := retainedControl(t, budget)
	var client, server int64
	var steady uint64
	for i := 0; i < 50; i++ {
		borrowedControl(t, c, false, "DATA\r\n")
		client += 6
		borrowedControl(t, c, true, "354 continue\r\n")
		server += 14
		c.ServerConsumed(server-14, server)
		resolved, approved := c.DataDecision(client)
		require.True(t, resolved)
		require.True(t, approved)
		borrowedControl(t, c, false, "body\r\n.\r\n")
		c.FinishData(client)
		client += 9
		borrowedControl(t, c, true, "250 accepted\r\n")
		server += 14
		c.ServerConsumed(server-14, server)
		require.Zero(t, c.ControlBytes())
		require.Len(t, c.session.retention.decisions, 1, "retired decisions must reuse retained descriptors")
		if i == 0 {
			steady = budget.used
		} else {
			require.Equal(t, steady, budget.used, "completed transactions cannot grow hidden control storage")
		}
	}
	require.Positive(t, budget.workspaceCalls)
	require.Less(t, budget.peak, uint64(64<<10), "short lines do not reserve a full 1MiB parser workspace")
	c.Close()
	require.Zero(t, budget.used)
}

func TestSMTPControlRetainedPartialBufferAndLineScratchRefuseBeforeSemanticMutation(t *testing.T) {
	budget := &controlBudgetFixture{limit: 64 << 10}
	c := retainedControl(t, budget)
	borrowedControl(t, c, false, "MAIL FROM:<sender@example.test>")
	require.Greater(t, budget.used, smtpControlDescriptorBytes)
	require.Empty(t, c.session.commands)
	budget.limit = budget.used
	payload := []byte("\n")
	require.False(t, c.ObservePayloadWithBudget(controlBorrowedSG{smtpStateSG{data: payload}}, payload, 1<<20))
	require.Equal(t, "workspace", budget.lastRefused)
	require.Empty(t, c.session.commands)
	require.Empty(t, c.session.data)
	c.Close()
	require.Zero(t, budget.used)
}

func TestSMTPControlRetainedSharedBudgetPreservesOtherControl(t *testing.T) {
	budget := &controlBudgetFixture{limit: 128 << 10}
	first, second := retainedControl(t, budget), retainedControl(t, budget)
	borrowedControl(t, first, false, "MAIL FROM:<first@example.test>\r\n")
	borrowedControl(t, second, false, "MAIL FROM:<second@example.test>\r\n")
	before := append([]smtpControlCommand(nil), second.session.commands...)
	budget.limit = budget.used
	payload := []byte(strings.Repeat("x", 128))
	require.False(t, first.ObservePayloadWithBudget(controlBorrowedSG{smtpStateSG{data: payload}}, payload, 1<<20))
	require.Equal(t, "buffer", budget.lastRefused)
	require.Equal(t, before, second.session.commands)
	first.Close()
	second.Close()
	require.Zero(t, budget.used)
}

func TestSMTPControlEndPreservesDecisionsButCloseIsTerminalForBothConstructors(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "retained"}[bounded], func(t *testing.T) {
			budget := &controlBudgetFixture{limit: 64 << 10}
			c := NewSMTPControl(1<<20, false)
			if bounded {
				c = retainedControl(t, budget)
			}
			borrowedControl(t, c, false, "DATA\r\n")
			c.End()
			resolved, approved := c.DataDecision(6)
			require.True(t, resolved)
			require.False(t, approved)
			c.Close()
			c.Close()
			require.Zero(t, budget.used)
			require.Empty(t, c.session.commands)
			require.Empty(t, c.session.data)
			require.Nil(t, c.session.parser)
			payload := []byte("NOOP\r\n")
			sg := controlBorrowedSG{smtpStateSG{data: payload}}
			require.False(t, c.ObservePayloadWithBudget(sg, payload, 1<<20))
			require.False(t, c.ObserveWithBudget(sg, 1<<20))
		})
	}
}

func TestSMTPControlBorrowedPayloadMismatchRefusesWithoutFetch(t *testing.T) {
	budget := &controlBudgetFixture{limit: 64 << 10}
	c := retainedControl(t, budget)
	before := budget.used
	require.False(t, c.ObservePayloadWithBudget(controlBorrowedSG{smtpStateSG{data: []byte("DATA\r\n")}}, []byte("bad"), 1<<20))
	require.Equal(t, before, budget.used)
	require.Empty(t, c.session.commands)
}

func TestSMTPControlEndedSTARTTLSCannotResolveClosedChannelTwice(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		for _, borrowed := range []bool{false, true} {
			t.Run(map[bool]string{false: "legacy", true: "retained"}[bounded]+"/"+map[bool]string{false: "fetch", true: "borrowed"}[borrowed], func(t *testing.T) {
				budget := &controlBudgetFixture{limit: 64 << 10}
				c := NewSMTPControl(1<<20, false)
				if bounded {
					c = retainedControl(t, budget)
				}
				borrowedControl(t, c, false, "STARTTLS\r\n")
				c.End()
				payload := []byte("220 ready\r\n")
				if borrowed {
					require.False(t, c.ObservePayloadWithBudget(controlBorrowedSG{smtpStateSG{data: payload, server: true}}, payload, 1<<20))
				} else {
					require.False(t, c.ObserveWithBudget(controlBorrowedSG{smtpStateSG{data: payload, server: true}}, 1<<20))
				}
				c.Close()
				require.Zero(t, budget.used)
			})
		}
	}
}

func TestSMTPControlRetainedContinuationMapCapacityStaysOwnedAfterDelete(t *testing.T) {
	budget := &controlBudgetFixture{limit: 128 << 10}
	c := retainedControl(t, budget)
	borrowedControl(t, c, false, "AUTH LOGIN\r\n")
	borrowedControl(t, c, true, "334 challenge\r\n")
	before := budget.used
	borrowedControl(t, c, false, "credential\r\n")
	require.NotNil(t, c.session.continuations)
	require.Greater(t, budget.used, before)
	held := budget.used
	require.True(t, c.Continuation(int64(len("AUTH LOGIN\r\ncredential\r\n"))))
	require.Empty(t, c.session.continuations)
	require.Equal(t, held, budget.used, "deletion cannot release still-allocated map backing")
	c.Close()
	require.Zero(t, budget.used)
}
