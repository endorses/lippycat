package packetreceipt

// v3 seals retirement requests until the local consumer joins its output work.
// Offline provenance remains an independently selected, sticky representation.
func validCustodyFormat(version int, offline uint32) bool {
	switch version {
	case 1:
		return offline == 0
	case 2:
		return offline == 1
	case 3:
		return offline <= 1
	default:
		return false
	}
}
