//go:build cli && !hunter && !tap && !all

package http

// The shared descriptors hold these native types only by pointer. CLI configuration
// inspection needs the pointer layouts without any of the capture implementation.
type HunterBufferSession struct{}
type hunterOriginal struct{}
type hunterHTTPConnection struct{}
