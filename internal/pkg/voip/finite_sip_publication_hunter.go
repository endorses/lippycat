//go:build hunter || all

package voip

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

type finiteSIPPublicationKey struct{}

func finiteSIPPublication(ctx context.Context) bool {
	enabled, _ := ctx.Value(finiteSIPPublicationKey{}).(bool)
	return enabled
}

// SetFiniteSIPPublication is called as part of preparing the file owner, before
// either native transport can analyze a packet.
func (p *VoIPPacketProcessor) SetFiniteSIPPublication(enabled bool) {
	if !enabled {
		return
	}
	if err := p.udpHandler.orchestrator.EnableDetachedPublication(); err != nil {
		panic(fmt.Errorf("configure finite UDP SIP publication: %w", err))
	}
	if p.tcpHandler != nil {
		if err := p.tcpHandler.orchestrator.EnableDetachedPublication(); err != nil {
			panic(fmt.Errorf("configure finite TCP SIP publication: %w", err))
		}
		if p.tcpHandler.finitePublication == nil {
			p.tcpHandler.finitePublication = &finiteTCPSIPPublication{
				turn: make(chan struct{}, 1), ready: make(chan struct{}), settled: make(chan struct{}), stopped: make(chan struct{}),
			}
		}
	}
}

// DrainFiniteSIPPublication publishes UDP SIP after its inline callback.
// JoinFiniteTCPPublication owns TCP's delivery lifecycle, including abort.
func (p *VoIPPacketProcessor) DrainFiniteSIPPublication(ctx context.Context) error {
	ctx = context.WithValue(ctx, finiteSIPPublicationKey{}, true)
	return p.udpHandler.orchestrator.DrainDetached(ctx)
}

// One parser callback at a time may dispatch. A callback yields only after
// releasing capture policy and keeps its existing native input reservation.
// TCP may have many callbacks per observation, but later callbacks cannot
// fill the sink while one waits for forwarding capacity.
type finiteTCPSIPPublication struct {
	turn    chan struct{}
	ready   chan struct{}
	settled chan struct{}
	stopped chan struct{}
	stop    sync.Once
}

func (p *finiteTCPSIPPublication) acquire(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-p.stopped:
		return false
	case p.turn <- struct{}{}:
	}
	select {
	case <-ctx.Done():
	case <-p.stopped:
	default:
		return true
	}
	p.release()
	return false
}

func (p *finiteTCPSIPPublication) release() { <-p.turn }

func (p *finiteTCPSIPPublication) awaitPublication(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-p.stopped:
		return false
	case p.ready <- struct{}{}:
	}
	select {
	case <-ctx.Done():
		return false
	case <-p.stopped:
		return false
	case <-p.settled:
		return true
	}
}

func (p *finiteTCPSIPPublication) abort() { p.stop.Do(func() { close(p.stopped) }) }

// JoinFiniteTCPPublication joins a native drain or EOF operation while the
// ordered file owner publishes each yielded callback using this context. The
// caller excludes new raw input and holds no capture policy or parser lock.
func (p *VoIPPacketProcessor) JoinFiniteTCPPublication(ctx context.Context, join func() error) error {
	if p.tcpHandler == nil || p.tcpHandler.finitePublication == nil {
		return join()
	}
	h := p.tcpHandler
	publication := h.finitePublication
	select {
	case <-publication.stopped:
		// A subsequent native Close must join its workers without
		// publishing a callback from the aborted observation.
		return join()
	default:
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, finiteSIPPublicationKey{}, true))
	defer cancel()
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()
	if h.ctx.Err() != nil {
		cancel()
	}
	joined := make(chan error, 1)
	go func() { joined <- join() }()
	for {
		select {
		case err := <-joined:
			err = errors.Join(err, h.orchestrator.DrainDetached(ctx))
			if err != nil {
				publication.abort()
			}
			return err
		case <-ctx.Done():
			publication.abort()
			return errors.Join(ctx.Err(), <-joined)
		case <-publication.ready:
			if err := h.orchestrator.DrainDetached(ctx); err != nil {
				publication.abort()
				return errors.Join(err, <-joined)
			}
			select {
			case <-ctx.Done():
				publication.abort()
				return errors.Join(ctx.Err(), <-joined)
			case publication.settled <- struct{}{}:
			}
		}
	}
}
