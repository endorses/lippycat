package pcap

import (
	"errors"
	"io"
	"sync"
	"testing"
)

func TestHandleCompileRejectsClosedHandle(t *testing.T) {
	h, err := OpenOffline("test_ethernet.pcap")
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	instructions, err := h.CompileBPFFilter("udp")
	if !errors.Is(err, io.EOF) || instructions != nil {
		t.Fatalf("closed compile returned instructions %v, error %v", instructions, err)
	}
}

func TestHandleCompileSerializesConcurrentReadsAndClose(t *testing.T) {
	h, err := OpenOffline("test_ethernet.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.SetBPFFilter("tcp or udp"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	compiled := make(chan struct{}, 4)
	failures := make(chan error, 5)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 100; i++ {
				_, err := h.CompileBPFFilter("tcp or udp")
				if errors.Is(err, io.EOF) {
					return
				}
				if err != nil {
					failures <- err
					return
				}
				if i == 0 {
					compiled <- struct{}{}
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for {
			_, _, err := h.ReadPacketData()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				failures <- err
				return
			}
		}
	}()
	close(start)
	// Require real native compilation before racing shutdown with further work.
	select {
	case <-compiled:
	case err := <-failures:
		t.Errorf("initial concurrent operation: %v", err)
	}
	h.Close()
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("concurrent compile/read: %v", err)
	}
}
