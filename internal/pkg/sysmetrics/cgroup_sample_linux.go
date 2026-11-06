//go:build linux

package sysmetrics

import (
	"bytes"
	"fmt"
)

type cgroupFileObservation struct {
	data []byte
	err  error
}

// cgroupSampleReader gives CPU and memory one sample-scoped view of process
// membership and visible mounts. It never caches across collections. Linux does
// not offer an atomic multi-file procfs snapshot: checking the topology again
// rejects an observed migration instead of publishing incompatible hierarchies.
type cgroupSampleReader struct {
	readFile func(string) ([]byte, error)
	observed map[string]cgroupFileObservation
}

func newCgroupSampleReader(readFile func(string) ([]byte, error)) *cgroupSampleReader {
	return &cgroupSampleReader{readFile: readFile, observed: make(map[string]cgroupFileObservation, 2)}
}

func (r *cgroupSampleReader) read(path string) ([]byte, error) {
	if path != "/proc/self/cgroup" && path != "/proc/self/mountinfo" {
		return r.readFile(path)
	}
	if previous, ok := r.observed[path]; ok {
		return previous.data, previous.err
	}
	data, err := r.readFile(path)
	r.observed[path] = cgroupFileObservation{data: bytes.Clone(data), err: err}
	return data, err
}

func (r *cgroupSampleReader) verify() error {
	for _, path := range []string{"/proc/self/cgroup", "/proc/self/mountinfo"} {
		previous, ok := r.observed[path]
		if !ok || previous.err != nil {
			continue
		}
		data, err := r.readFile(path)
		if err != nil {
			return fmt.Errorf("recheck metrics cgroup topology: %w", err)
		}
		if !bytes.Equal(data, previous.data) {
			return fmt.Errorf("metrics cgroup topology changed during collection")
		}
	}
	return nil
}
