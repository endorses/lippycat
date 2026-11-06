package filtering

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestCanonicalizePhonePatternValidatesBeforeNormalization(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"49123456789", "49123456789"}, {"+49 123-456.789", "49123456789"},
		{"(+49) 123-456 789", "49123456789"}, {"0049123456789", "49123456789"}, {"01149123456789", "49123456789"},
		{"tel:+49123456789", "49123456789"}, {"sip:0049123456789@domain.com", "49123456789"},
		{"sips:+49123456789@domain.com;tag=xyz", "49123456789"}, {"SIP:+49123456789@domain.com", "49123456789"},
		{"tel:+49123456789;ext=23", "49123456789"},
		{"sip:+49123456789;user=phone@host", "49123456789"},
		{"tel:+49123456789?subject=23", "49123456789"},
		{"*456789", "*456789"}, {"0049*", "49*"}, {"*0049123456789", "*49123456789"},
		{"*456*", "*456*"}, {"*", "*"}, {"001", "1"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := CanonicalizePhonePattern(tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			again, err := CanonicalizePhonePattern(got)
			require.NoError(t, err)
			require.Equal(t, got, again, "canonical output must survive subsequent capture compilation")
		})
	}
	for _, input := range []string{"", " ", "+", "00", "011", "*00", "011*", "*011*", "**", "***", "12x34", "alice123", "sip:alice123@domain.com", "tel:12x34", "12*34", "12**", "\\*1234", "1234\\", "1234%", "1234%2", "1234%31", "12\x0034", "12\n34", "１２３４", "+12+34", "12+34", "sip:1234@", "1234@domain.com", "sip:1234@bad host", "sip:1234@a@b", "http:1234", "1234;junk", "tel:12x34;ext=23", "tel:1234;bad metadata", "(1234", "1234)", "000049123456789", "0110049123456789", "0001149123456789"} {
		t.Run("invalid_"+input, func(t *testing.T) {
			got, err := CanonicalizePhonePattern(input)
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

func TestNormalizeObservedPhoneIsLenientAndSeparateFromSelectors(t *testing.T) {
	for _, input := range []string{"+49 (123) 456-789", "0049123456789", "01149123456789", "sip:+49123456789;user=phone@example.test", "tel:+49123456789;ext=23"} {
		require.Equal(t, "49123456789", NormalizeObservedPhone(input), input)
	}
	require.Equal(t, "1234", NormalizeObservedPhone("12x34"), "wire extraction retains established lenient behavior")
	_, err := CanonicalizePhonePattern("12x34")
	require.Error(t, err, "configured authority must remain strict")
	require.Empty(t, NormalizeObservedPhone("alice"))
}
