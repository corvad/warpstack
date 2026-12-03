//go:build linux && (amd64 || arm64)

package ntpd

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

const (
	batchSize     = 256
	readBuffer    = 16 << 20
	writeBuffer   = 1 << 20
	inSize        = 2048
	controlSize   = 64
	timestampsOpt = syscall.SO_TIMESTAMPNS
	geoSampleRate = 16
)

type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [4]byte
}

type batch struct {
	recv    [batchSize]mmsghdr
	send    [batchSize]mmsghdr
	names   [batchSize]syscall.RawSockaddrAny
	inIov   [batchSize]syscall.Iovec
	outIov  [batchSize]syscall.Iovec
	in      [batchSize][inSize]byte
	out     [batchSize][inSize]byte
	control [batchSize][controlSize]byte
	self    [batchSize]bool
}

func newBatch() *batch {
	b := &batch{}
	for i := range batchSize {
		b.inIov[i].Base = &b.in[i][0]
		b.inIov[i].SetLen(inSize)
		b.outIov[i].Base = &b.out[i][0]
		b.outIov[i].SetLen(inSize)
		h := &b.recv[i].hdr
		h.Name = (*byte)(unsafe.Pointer(&b.names[i]))
		h.Iov = &b.inIov[i]
		h.Iovlen = 1
		h.Control = &b.control[i][0]
	}
	return b
}

func (b *batch) reset(n int) {
	for i := range n {
		b.recv[i].hdr.Namelen = syscall.SizeofSockaddrAny
		b.recv[i].hdr.SetControllen(controlSize)
		b.recv[i].hdr.Flags = 0
		b.recv[i].n = 0
	}
}

func sourceOf(sa *syscall.RawSockaddrAny) (netip.AddrPort, bool) {
	switch sa.Addr.Family {
	case syscall.AF_INET:
		in := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&in.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(in.Addr), port), true
	case syscall.AF_INET6:
		in := (*syscall.RawSockaddrInet6)(unsafe.Pointer(sa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&in.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom16(in.Addr), port), true
	}
	return netip.AddrPort{}, false
}

func kernelTime(h *syscall.Msghdr, control []byte) (time.Time, bool) {
	n := int(h.Controllen)
	hdr := syscall.CmsgLen(0)
	for off := 0; off+hdr <= n; {
		c := (*syscall.Cmsghdr)(unsafe.Pointer(&control[off]))
		length := int(c.Len)
		if length < hdr || off+length > n {
			return time.Time{}, false
		}
		if c.Level == syscall.SOL_SOCKET && c.Type == timestampsOpt && length >= hdr+int(unsafe.Sizeof(syscall.Timespec{})) {
			ts := (*syscall.Timespec)(unsafe.Pointer(&control[off+hdr]))
			if ts.Sec == 0 && ts.Nsec == 0 {
				return time.Time{}, false
			}
			return time.Unix(int64(ts.Sec), int64(ts.Nsec)), true
		}
		off += syscall.CmsgSpace(length - hdr)
	}
	return time.Time{}, false
}

func tuneSocket(conn *net.UDPConn, logger *slog.Logger) {
	if err := conn.SetReadBuffer(readBuffer); err != nil {
		logger.Warn("cannot raise the NTP receive buffer", "error", err)
	}
	if err := conn.SetWriteBuffer(writeBuffer); err != nil {
		logger.Warn("cannot raise the NTP send buffer", "error", err)
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var serr error
	rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, timestampsOpt, 1)
	})
	if serr != nil {
		logger.Warn("kernel receive timestamps unavailable, using process time", "error", serr)
	}
}

func (s *Server) serve(ctx context.Context, conn *net.UDPConn) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return s.serveSimple(ctx, conn)
	}
	b := newBatch()
	resetCount := batchSize
	var sampleIdx uint32
	retune := time.Now().Add(time.Minute)
	for {
		b.reset(resetCount)
		var got int
		var errno syscall.Errno
		err := rc.Read(func(fd uintptr) bool {
			n, _, e := syscall.Syscall6(sysRecvmmsg, fd, uintptr(unsafe.Pointer(&b.recv[0])), batchSize, syscall.MSG_DONTWAIT, 0, 0)
			if e == syscall.EAGAIN || e == syscall.EINTR {
				return false
			}
			got, errno = int(n), e
			return true
		})
		now := time.Now()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if errno != 0 {
			resetCount = 0
			if errno == syscall.ENOMEM || errno == syscall.ENOBUFS {
				continue
			}
			return errno
		}
		resetCount = got
		st := s.status(now)
		var batchReq, batchInv, batchLim uint64
		m := 0
		for i := range got {
			h := &b.recv[i].hdr
			src, ok := sourceOf(&b.names[i])
			if !ok {
				batchReq++
				batchInv++
				continue
			}
			received, ok := kernelTime(h, b.control[i][:])
			if !ok || received.After(now) {
				received = now
			}
			size := min(int(b.recv[i].n), inSize)
			sampleGeo := sampleIdx&(geoSampleRate-1) == 0
			sampleIdx++
			n, self, req, inv, lim := s.handlePacket(b.in[i][:size], src, st, received, now, b.out[m][:], sampleGeo, geoSampleRate)
			batchReq += req
			batchInv += inv
			batchLim += lim
			if n == 0 {
				continue
			}
			b.self[m] = self
			b.outIov[m].SetLen(n)
			sh := &b.send[m].hdr
			sh.Name = h.Name
			sh.Namelen = h.Namelen
			sh.Iov = &b.outIov[m]
			sh.Iovlen = 1
			sh.Control = nil
			sh.Controllen = 0
			m++
		}
		if batchReq > 0 {
			s.requests.Add(batchReq)
		}
		if batchInv > 0 {
			s.invalid.Add(batchInv)
		}
		if batchLim > 0 {
			s.limited.Add(batchLim)
		}
		s.sendAll(rc, b, m)
		if now.After(retune) {
			conn.SetReadBuffer(readBuffer)
			conn.SetWriteBuffer(writeBuffer)
			retune = now.Add(time.Minute)
		}
	}
}

func (s *Server) sendAll(rc syscall.RawConn, b *batch, m int) {
	for sent := 0; sent < m; {
		var n int
		var errno syscall.Errno
		err := rc.Write(func(fd uintptr) bool {
			r, _, e := syscall.Syscall6(sysSendmmsg, fd, uintptr(unsafe.Pointer(&b.send[sent])), uintptr(m-sent), syscall.MSG_DONTWAIT, 0, 0)
			if e == syscall.EAGAIN || e == syscall.EINTR {
				return false
			}
			n, errno = int(r), e
			return true
		})
		if err != nil {
			return
		}
		if errno != 0 || n <= 0 {
			if errno != 0 {
				s.sendErrors.Add(1)
			}
			sent++
			continue
		}
		var selfSent uint64
		for i := sent; i < sent+n; i++ {
			if b.self[i] {
				selfSent++
			}
		}
		if selfSent > 0 {
			s.self.Add(selfSent)
		}
		if ext := uint64(n) - selfSent; ext > 0 {
			s.replies.Add(ext)
		}
		sent += n
	}
}
