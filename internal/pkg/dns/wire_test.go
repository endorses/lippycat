package dns

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func wireQuestion(name []byte, kind, class uint16) []byte {
	out := append([]byte(nil), name...)
	out = binary.BigEndian.AppendUint16(out, kind)
	return binary.BigEndian.AppendUint16(out, class)
}
func wireQuestions(opcode byte, questions ...[]byte) []byte {
	out := make([]byte, 12)
	out[2] = opcode << 3
	binary.BigEndian.PutUint16(out[4:6], uint16(len(questions)))
	for _, q := range questions {
		out = append(out, q...)
	}
	return out
}
func wireLabels(labels ...[]byte) []byte {
	var out []byte
	for _, label := range labels {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
func wireIdentity(t *testing.T, wire []byte) [32]byte {
	t.Helper()
	id, count, ok := QuestionIdentity(wire)
	require.True(t, ok)
	require.Equal(t, binary.BigEndian.Uint16(wire[4:6]), count)
	return id
}

func TestWireQuestionIdentityCaseCompressionAndResponseFlags(t *testing.T) {
	name := wireLabels([]byte("MiXeD"), []byte("Example"), []byte("TEST"))
	first := wireQuestion(name, 1, 1)
	plain := wireQuestions(0, first, wireQuestion(wireLabels([]byte("mixed"), []byte("example"), []byte("test")), 28, 1))
	compressed := wireQuestions(0, first, wireQuestion([]byte{0xc0, 12}, 28, 1))
	want := wireIdentity(t, plain)
	require.Equal(t, want, wireIdentity(t, compressed))
	response := append([]byte(nil), compressed...)
	response[0], response[1] = 0xab, 0xcd
	response[2] |= 0x87
	response[3] = 0x83
	require.Equal(t, want, wireIdentity(t, response), "ID/QR/response flags do not change question identity")
	// A response's answer sections are validated but do not alter its questions.
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 192, 0, 2, 1)
	require.Equal(t, want, wireIdentity(t, response))
}
func TestWireQuestionIdentityPreservesLabelBoundariesBinaryTypeClassOpcodeAndOrder(t *testing.T) {
	a := wireQuestion(wireLabels([]byte("one")), 1, 1)
	b := wireQuestion(wireLabels([]byte("two")), 28, 1)
	base := wireIdentity(t, wireQuestions(0, a, b))
	for name, wire := range map[string][]byte{
		"question order": wireQuestions(0, b, a), "question count": wireQuestions(0, a), "second name": wireQuestions(0, a, wireQuestion(wireLabels([]byte("other")), 28, 1)),
		"type": wireQuestions(0, a, wireQuestion(wireLabels([]byte("two")), 1, 1)), "class": wireQuestions(0, a, wireQuestion(wireLabels([]byte("two")), 28, 3)), "opcode": wireQuestions(5, a, b),
	} {
		require.NotEqual(t, base, wireIdentity(t, wire), name)
	}
	dot := wireIdentity(t, wireQuestions(0, wireQuestion(wireLabels([]byte("a.b")), 1, 1)))
	require.NotEqual(t, dot, wireIdentity(t, wireQuestions(0, wireQuestion(wireLabels([]byte("a"), []byte("b")), 1, 1))))
	invalid := wireIdentity(t, wireQuestions(0, wireQuestion(wireLabels([]byte{0xff}), 1, 1)))
	require.NotEqual(t, invalid, wireIdentity(t, wireQuestions(0, wireQuestion(wireLabels([]byte{0xfe}), 1, 1))))
	require.NotEqual(t, invalid, wireIdentity(t, wireQuestions(0, wireQuestion(wireLabels([]byte("\uFFFD")), 1, 1))), "UTF-8 sanitization must not collapse distinct wire names")
}
func TestWireQuestionIdentityRequiresWholeValidMessage(t *testing.T) {
	valid := wireQuestions(0, wireQuestion(wireLabels([]byte("valid")), 1, 1))
	for i := 0; i < len(valid); i++ {
		id, n, ok := QuestionIdentity(valid[:i])
		require.False(t, ok)
		require.Zero(t, id)
		require.Zero(t, n)
	}
	for _, wire := range [][]byte{append(append([]byte(nil), valid...), 0), wireQuestions(0, wireQuestion([]byte{0xc0, 12}, 1, 1)), wireQuestions(0, wireQuestion([]byte{0x40, 0}, 1, 1)), make([]byte, 65536)} {
		id, n, ok := QuestionIdentity(wire)
		require.False(t, ok)
		require.Zero(t, id)
		require.Zero(t, n)
	}
	// Complete questions cannot authorize a response whose declared answer fails.
	bad := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(bad[6:8], 1)
	bad = append(bad, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 3, 192, 0, 2)
	require.False(t, ValidateWire(bad))
	id, n, ok := QuestionIdentity(bad)
	require.False(t, ok)
	require.Zero(t, id)
	require.Zero(t, n)
	empty := wireQuestions(0)
	_, n, ok = QuestionIdentity(empty)
	require.True(t, ok)
	require.Zero(t, n, "zero questions remain explicit; correlation decides whether they can associate")
}
func TestWireValidationAndQuestionIdentityAllocateNoMemory(t *testing.T) {
	wire := wireQuestions(0, wireQuestion(wireLabels([]byte("first"), []byte("test")), 1, 1), wireQuestion([]byte{0xc0, 12}, 28, 1))
	require.Zero(t, testing.AllocsPerRun(100, func() {
		if !ValidateWire(wire) {
			panic("validation")
		}
		_, _, ok := QuestionIdentity(wire)
		if !ok {
			panic("identity")
		}
	}))
}
