// File: internal/tunnel/channeltun.go
// Purpose: Implements a channel-backed tun.Device decoupling wireguard-go packet I/O from
// Wintun (Mode A) and WinDivert (Mode B) dataplanes.

package tunnel

import (
	"errors"
	"io"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// ChannelTUN is an in-memory packet-oriented tun.Device backed by Go channels,
// allowing external dataplanes (Wintun or WinDivert) to share one WireGuard engine.
type ChannelTUN struct {
	mtu       int
	outbound  chan []byte
	events    chan tun.Event
	done      chan struct{}
	closeOnce sync.Once

	cbMu      sync.RWMutex
	onInbound func([]byte)
}

var _ tun.Device = (*ChannelTUN)(nil)

// NewChannelTUN constructs a ChannelTUN with the specified MTU and initial inbound handler.
func NewChannelTUN(mtu int, onInbound func([]byte)) *ChannelTUN {
	if mtu <= 0 {
		mtu = 1420
	}
	ch := &ChannelTUN{
		mtu:       mtu,
		outbound:  make(chan []byte, 512),
		events:    make(chan tun.Event, 4),
		done:      make(chan struct{}),
		onInbound: onInbound,
	}
	ch.events <- tun.EventUp
	return ch
}

// SetOnInbound replaces the callback invoked for decrypted inbound IP packets from WireGuard.
func (c *ChannelTUN) SetOnInbound(fn func([]byte)) {
	c.cbMu.Lock()
	c.onInbound = fn
	c.cbMu.Unlock()
}

// InjectOutbound queues a raw IP packet to be encrypted and sent through WireGuard.
func (c *ChannelTUN) InjectOutbound(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	select {
	case <-c.done:
		return io.ErrClosedPipe
	default:
	}

	select {
	case c.outbound <- cp:
		return nil
	case <-c.done:
		return io.ErrClosedPipe
	}
}

func (c *ChannelTUN) File() *os.File        { return nil }
func (c *ChannelTUN) Name() (string, error) { return "channeltun", nil }
func (c *ChannelTUN) MTU() (int, error)     { return c.mtu, nil }
func (c *ChannelTUN) BatchSize() int        { return 1 }
func (c *ChannelTUN) Events() <-chan tun.Event {
	return c.events
}

func (c *ChannelTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, errors.New("empty buffer slice")
	}
	select {
	case <-c.done:
		return 0, os.ErrClosed
	case pkt, ok := <-c.outbound:
		if !ok {
			return 0, os.ErrClosed
		}
		if offset >= len(bufs[0]) {
			return 0, errors.New("offset exceeds buffer capacity")
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}

func (c *ChannelTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-c.done:
		return 0, os.ErrClosed
	default:
	}

	c.cbMu.RLock()
	fn := c.onInbound
	c.cbMu.RUnlock()

	written := 0
	for _, b := range bufs {
		if offset >= len(b) {
			continue
		}
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		if fn != nil {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			fn(cp)
		}
		written++
	}
	return written, nil
}

func (c *ChannelTUN) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		close(c.events)
	})
	return nil
}
