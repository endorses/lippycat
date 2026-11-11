package capture

import (
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func namespaceFragment(offset uint16, more bool, payload string) *layers.IPv4 {
	return createIPv4Fragment("192.0.2.1", "198.51.100.1", 42, offset, more, []byte(payload))
}

func TestIPv4ScopedDefragmenterSeparatesIdenticalTuples(t *testing.T) {
	d := NewIPv4Defragmenter()
	at := time.Time{}
	out, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "FIRSTONE"), at, "section0/interface0")
	require.NoError(t, err)
	require.Nil(t, out)
	out, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "two"), at, "section0/interface1")
	require.NoError(t, err)
	require.Nil(t, out, "another interface cannot complete the first datagram")
	require.Equal(t, 2, d.Snapshot().InFlightDatagrams)
	out, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "one"), at, "section0/interface0")
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, "FIRSTONEone", string(out.Payload))
	out, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "SECONDTO"), at, "section0/interface1")
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, "SECONDTOtwo", string(out.Payload))
	require.EqualValues(t, 2, d.Snapshot().CompletedDatagrams)
	require.Zero(t, d.Snapshot().InFlightPayloadBytes)
}

func TestIPv4ScopedDefragmenterInvalidationStaysInNamespace(t *testing.T) {
	for _, mode := range []string{"conflict", "malformed", "whole packet"} {
		t.Run(mode, func(t *testing.T) {
			d := NewIPv4Defragmenter()
			at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
			for _, namespace := range []string{"a", "b"} {
				out, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "ORIGINAL"), at, namespace)
				require.NoError(t, err)
				require.Nil(t, out)
			}
			packet := namespaceFragment(0, true, "CONFLICT")
			if mode == "malformed" {
				packet = namespaceFragment(0, true, "bad")
			}
			if mode == "whole packet" {
				packet = namespaceFragment(0, false, "WHOLE")
			}
			_, err := d.DefragIPv4ScopedWithTimestamp(packet, at, "a")
			if mode == "whole packet" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			require.Equal(t, 1, d.Snapshot().InFlightDatagrams)
			out, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "end"), at, "b")
			require.NoError(t, err)
			require.NotNil(t, out)
			require.Equal(t, "ORIGINALend", string(out.Payload))
		})
	}
}

func TestIPv4ScopedDefragmenterSharesConfiguredLimits(t *testing.T) {
	for _, mode := range []string{"datagrams", "fragments", "payload"} {
		t.Run(mode, func(t *testing.T) {
			config := IPv4DefragConfig{MaxDatagrams: 2, MaxFragments: 3, MaxPayloadBytes: 24, MaxFragmentsPerDatagram: 3}
			if mode == "fragments" {
				config.MaxFragments = 2
				config.MaxFragmentsPerDatagram = 2
			}
			if mode == "payload" {
				config.MaxPayloadBytes = 16
			}
			d, err := NewIPv4DefragmenterWithConfig(config)
			require.NoError(t, err)
			at := time.Unix(0, 0)
			for _, namespace := range []string{"a", "b"} {
				_, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "ORIGINAL"), at, namespace)
				require.NoError(t, err)
			}
			namespace, fragment := "c", namespaceFragment(0, true, "TOO-MUCH")
			if mode != "datagrams" {
				namespace = "a"
				fragment = namespaceFragment(8, false, "tail")
			}
			out, err := d.DefragIPv4ScopedWithTimestamp(fragment, at, namespace)
			require.ErrorContains(t, err, "capacity exhausted")
			require.Nil(t, out)
			snapshot := d.Snapshot()
			require.Equal(t, 2, snapshot.InFlightDatagrams)
			require.Equal(t, 2, snapshot.InFlightFragments)
			require.Equal(t, 16, snapshot.InFlightPayloadBytes)
			require.Zero(t, snapshot.CapacityEvictions)
			require.Equal(t, 1, d.DiscardNamespace("b"))
			out, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "tail"), at, "a")
			require.NoError(t, err)
			require.NotNil(t, out)
			require.Equal(t, "ORIGINALtail", string(out.Payload))
			require.Zero(t, d.Snapshot().InFlightDatagrams)
		})
	}
}

func TestIPv4ScopedDefragmenterRetirementLegacyAndSharedExpiry(t *testing.T) {
	d := NewIPv4Defragmenter()
	at := time.Time{}
	_, err := d.DefragIPv4WithTimestamp(namespaceFragment(0, true, "LEGACY00"), at)
	require.NoError(t, err)
	_, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "SCOPED00"), at, "scoped")
	require.NoError(t, err)
	require.Equal(t, 1, d.DiscardNamespace("scoped"))
	require.Zero(t, d.DiscardNamespace("scoped"))
	require.Zero(t, d.Snapshot().ExpiredDatagrams)
	out, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "end"), at, "")
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, "LEGACY00end", string(out.Payload))
	_, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "SCOPED00"), at, "scoped")
	require.NoError(t, err)
	d.AdvanceTime(at.Add(d.config.StaleAge))
	require.Zero(t, d.Snapshot().InFlightDatagrams)
	require.EqualValues(t, 1, d.Snapshot().ExpiredDatagrams)
	out, err = d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "end"), at, "scoped")
	require.NoError(t, err)
	require.Nil(t, out, "backward time cannot revive retired first-fragment state")
}

func TestIPv4ScopedDefragmenterConcurrentNamespaces(t *testing.T) {
	d := NewIPv4Defragmenter()
	var workers sync.WaitGroup
	for _, namespace := range []string{"a", "b", "c"} {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 25 {
				first, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(0, true, "ORIGINAL"), time.Time{}, namespace)
				if err != nil || first != nil {
					t.Errorf("first fragment: %v", err)
					return
				}
				last, err := d.DefragIPv4ScopedWithTimestamp(namespaceFragment(8, false, "end"), time.Time{}, namespace)
				if err != nil || last == nil {
					t.Errorf("last fragment: %v", err)
					return
				}
			}
		}()
	}
	workers.Wait()
	require.EqualValues(t, 75, d.Snapshot().CompletedDatagrams)
	require.Zero(t, d.Snapshot().InFlightDatagrams)
}
