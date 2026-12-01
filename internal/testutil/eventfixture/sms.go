package eventfixture

import (
	"fmt"
	"unicode/utf16"
)

// MultipartSMSMessage builds one of two UCS-2 SMS-SUBMIT parts in a SIP
// MESSAGE over UDP. The same call ID reproduces the same SIP transaction.
func MultipartSMSMessage(callID, text string, reference, part byte) []byte {
	user := []byte{5, 0, 3, reference, 2, part}
	for _, unit := range utf16.Encode([]rune(text)) {
		user = append(user, byte(unit>>8), byte(unit))
	}
	tpdu := append([]byte{0x41, 0, 2, 0x91, 0x21, 0, 8, byte(len(user))}, user...)
	body := append([]byte{0, part + 1, 0, 0, byte(len(tpdu))}, tpdu...)
	message := fmt.Sprintf("MESSAGE sip:bob@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>\r\nCall-ID: %s\r\nCSeq: 1 MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-%s\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Length: %d\r\n\r\n", callID, callID, len(body))
	return append([]byte(message), body...)
}
