package signatures

import "encoding/binary"

// ScopedLookupKey qualifies internal bounded analysis maps. Empty namespaces
// preserve legacy keys. The result is neither a display ID nor wire metadata.
func ScopedLookupKey(namespace, value string) string {
	if namespace == "" {
		return value
	}
	key := binary.BigEndian.AppendUint64([]byte("detector-scope-v1\x00"), uint64(len(namespace)))
	key = append(key, namespace...)
	key = append(key, value...)
	return string(key)
}
