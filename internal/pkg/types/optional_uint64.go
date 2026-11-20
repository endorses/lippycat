package types

// CloneOptionalUint64 detaches optional diagnostic counts while preserving an
// older source's unavailable value versus measured zero.
func CloneOptionalUint64(value *uint64) *uint64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
