package gpuaccel

import "fmt"

// ValidateBackend checks the configured backend name without initializing a
// device. Empty retains the caller's existing omitted-backend behavior. A valid
// backend can still be unavailable at runtime, where CPU fallback applies.
func ValidateBackend(name string) error {
	switch name {
	case "", "auto", "cuda", "opencl", "cpu-simd":
		return nil
	default:
		return fmt.Errorf("%w: backend must be auto, cuda, opencl, or cpu-simd", ErrInvalidBackend)
	}
}
