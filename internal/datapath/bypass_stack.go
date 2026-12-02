//go:build windows

// File: internal/datapath/bypass_stack.go
// Purpose: Implements DirectBypassStack using gVisor TCP/UDP forwarders bound directly
// to the active physical NIC for non-targeted apps in Mode A (Wintun).

package datapath

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/local/wfp-vpn/internal/netif"
)

// DirectBypassStack terminates non-target TCP/UDP traffic from Wintun in a userspace
// gVisor stack and forwards it directly out the pinned physical NIC, bypassing the tunnel.
type DirectBypassStack struct {
	ep           *channel.Endpoint
	stack        *stack.Stack
	notifyHandle *channel.NotificationHandle
	onInbound    func([]byte)

	physIf4 atomic.Uint32
	physIf6 atomic.Uint32

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// NewDirectBypassStack creates and starts a DirectBypassStack pinned to ifIndex4 / ifIndex6.
func NewDirectBypassStack(mtu int, ifIndex4, ifIndex6 uint32, onInbound func([]byte)) (*DirectBypassStack, error) {
	if mtu <= 0 {
		mtu = 1420
	}
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	}
	s := stack.New(opts)
	ep := channel.New(1024, uint32(mtu), "")

	ctx, cancel := context.WithCancel(context.Background())
	b := &DirectBypassStack{
		ep:        ep,
		stack:     s,
		onInbound: onInbound,
		ctx:       ctx,
		cancel:    cancel,
	}
	b.physIf4.Store(ifIndex4)
	b.physIf6.Store(ifIndex6)

	b.notifyHandle = ep.AddNotify(b)
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("bypass CreateNIC: %v", tcpipErr)
	}
	if tcpipErr := s.SetPromiscuousMode(1, true); tcpipErr != nil {
		cancel()
		s.Close()
		return nil, fmt.Errorf("bypass SetPromiscuousMode: %v", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(1, true); tcpipErr != nil {
		cancel()
		s.Close()
		return nil, fmt.Errorf("bypass SetSpoofing: %v", tcpipErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	tcpFwd := tcp.NewForwarder(s, 0, 1024, b.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, b.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return b, nil
}

// SetPhysicalInterfaces updates the pinned physical NIC indices (e.g., on network roaming).
func (b *DirectBypassStack) SetPhysicalInterfaces(ifIndex4, ifIndex6 uint32) {
	b.physIf4.Store(ifIndex4)
	b.physIf6.Store(ifIndex6)
}

// InjectOutbound feeds a raw IPv4/IPv6 packet from Wintun into the bypass stack.
func (b *DirectBypassStack) InjectOutbound(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	switch pkt[0] >> 4 {
	case 4:
		b.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	case 6:
		b.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
	default:
		pkb.DecRef()
	}
}

// WriteNotify implements channel.Notification and emits reply IP packets back to Wintun.
func (b *DirectBypassStack) WriteNotify() {
	for {
		pkt := b.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		if b.onInbound != nil {
			b.onInbound(view.AsSlice())
		}
		view.Release()
	}
}

func (b *DirectBypassStack) controlPinPhysical(network, address string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		switch network {
		case "tcp4", "udp4":
			if idx := b.physIf4.Load(); idx > 0 {
				sockErr = netif.PinSocketToInterface(windows.Handle(fd), windows.AF_INET, idx)
			}
		case "tcp6", "udp6":
			if idx := b.physIf6.Load(); idx > 0 {
				sockErr = netif.PinSocketToInterface(windows.Handle(fd), windows.AF_INET6, idx)
			}
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func forwardAddrFromID(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	addr, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), id.LocalPort), true
}

func (b *DirectBypassStack) handleTCP(r *tcp.ForwarderRequest) {
	dst, ok := forwardAddrFromID(r.ID())
	if !ok {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	guestConn := gonet.NewTCPConn(&wq, ep)

	go func() {
		defer guestConn.Close()

		network := "tcp4"
		if dst.Addr().Is6() {
			network = "tcp6"
		}
		dialer := &net.Dialer{
			Timeout: 10 * time.Second,
			Control: b.controlPinPhysical,
		}
		remoteConn, err := dialer.DialContext(b.ctx, network, dst.String())
		if err != nil {
			return
		}
		defer remoteConn.Close()

		errCh := make(chan error, 2)
		go func() {
			_, err := io.Copy(remoteConn, guestConn)
			errCh <- err
		}()
		go func() {
			_, err := io.Copy(guestConn, remoteConn)
			errCh <- err
		}()
		<-errCh
	}()
}

func (b *DirectBypassStack) handleUDP(r *udp.ForwarderRequest) {
	dst, ok := forwardAddrFromID(r.ID())
	if !ok {
		return
	}
	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return
	}
	guestConn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer guestConn.Close()

		network := "udp4"
		if dst.Addr().Is6() {
			network = "udp6"
		}
		dialer := &net.Dialer{
			Timeout: 5 * time.Second,
			Control: b.controlPinPhysical,
		}
		remoteConn, err := dialer.DialContext(b.ctx, network, dst.String())
		if err != nil {
			return
		}
		defer remoteConn.Close()

		const idleTimeout = 45 * time.Second
		done := make(chan struct{})
		var once sync.Once
		stop := func() {
			once.Do(func() { close(done) })
		}

		go func() {
			buf := make([]byte, 65535)
			for {
				_ = remoteConn.SetReadDeadline(time.Now().Add(idleTimeout))
				n, err := remoteConn.Read(buf)
				if err != nil {
					stop()
					return
				}
				if _, err := guestConn.Write(buf[:n]); err != nil {
					stop()
					return
				}
			}
		}()

		go func() {
			buf := make([]byte, 65535)
			for {
				_ = guestConn.SetReadDeadline(time.Now().Add(idleTimeout))
				n, err := guestConn.Read(buf)
				if err != nil {
					stop()
					return
				}
				if _, err := remoteConn.Write(buf[:n]); err != nil {
					stop()
					return
				}
			}
		}()

		select {
		case <-done:
		case <-b.ctx.Done():
		}
	}()
}

// Close shuts down the bypass gVisor stack and cancels active forwarder connections.
func (b *DirectBypassStack) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		b.stack.RemoveNIC(1)
		b.stack.Close()
		b.ep.RemoveNotify(b.notifyHandle)
		b.ep.Close()
	})
	return nil
}
