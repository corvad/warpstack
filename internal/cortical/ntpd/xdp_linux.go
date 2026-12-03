//go:build linux && (amd64 || arm64)

package ntpd

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/corvad/warpstack/internal/cortical/ratelimit"
)

const (
	bpfMapCreate     = 0
	bpfMapLookupElem = 1
	bpfMapUpdateElem = 2
	bpfProgLoad      = 5
	bpfLinkCreate    = 28

	bpfProgTypeXDP   = 6
	bpfAttachTypeXDP = 37

	xdpFlagsSKBMode = 1 << 1
	xdpFlagsDRVMode = 1 << 2
)

type xdpStats struct {
	requests uint64
	replies  uint64
	limited  uint64
	invalid  uint64
}

type xdpFastPath struct {
	logger      *slog.Logger
	iface       string
	mode        string
	v4Addr      netip.Addr
	v6Addr      netip.Addr
	port        uint16
	numCPU      int
	rlSeed      uint64
	progFD      int
	linkFD      int
	cfgFD       int
	statsFD     int
	rlFD        int
	sampleFD    int
	sampleSeqFD int
	lastSeq     uint64

	mu          sync.Mutex
	closed      bool
	closedStats xdpStats
}

func bpfSyscall(cmd int, attr unsafe.Pointer, size uintptr) (int, error) {
	r1, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if errno != 0 {
		return -1, errno
	}
	return int(r1), nil
}

func bpfCreateMap(m bpfMapSpec) (int, error) {
	var attr [64]byte
	binary.LittleEndian.PutUint32(attr[0:], m.Type)
	binary.LittleEndian.PutUint32(attr[4:], m.KeySize)
	binary.LittleEndian.PutUint32(attr[8:], m.ValueSize)
	binary.LittleEndian.PutUint32(attr[12:], m.MaxEntries)
	binary.LittleEndian.PutUint32(attr[16:], m.Flags)
	return bpfSyscall(bpfMapCreate, unsafe.Pointer(&attr[0]), uintptr(len(attr)))
}

func bpfUpdateElem(mapFD int, key, val unsafe.Pointer) error {
	var attr [32]byte
	binary.LittleEndian.PutUint32(attr[0:], uint32(mapFD))
	binary.LittleEndian.PutUint64(attr[8:], uint64(uintptr(key)))
	binary.LittleEndian.PutUint64(attr[16:], uint64(uintptr(val)))
	_, err := bpfSyscall(bpfMapUpdateElem, unsafe.Pointer(&attr[0]), uintptr(len(attr)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	return err
}

func bpfLookupElem(mapFD int, key, val unsafe.Pointer) error {
	var attr [32]byte
	binary.LittleEndian.PutUint32(attr[0:], uint32(mapFD))
	binary.LittleEndian.PutUint64(attr[8:], uint64(uintptr(key)))
	binary.LittleEndian.PutUint64(attr[16:], uint64(uintptr(val)))
	_, err := bpfSyscall(bpfMapLookupElem, unsafe.Pointer(&attr[0]), uintptr(len(attr)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	return err
}

func bpfLoadXDP(insns []byte, license string) (int, error) {
	licBytes := append([]byte(license), 0)
	logBuf := make([]byte, 64*1024)
	var attr [128]byte
	binary.LittleEndian.PutUint32(attr[0:], bpfProgTypeXDP)
	binary.LittleEndian.PutUint32(attr[4:], uint32(len(insns)/8))
	binary.LittleEndian.PutUint64(attr[8:], uint64(uintptr(unsafe.Pointer(&insns[0]))))
	binary.LittleEndian.PutUint64(attr[16:], uint64(uintptr(unsafe.Pointer(&licBytes[0]))))
	binary.LittleEndian.PutUint32(attr[24:], 1)
	binary.LittleEndian.PutUint32(attr[28:], uint32(len(logBuf)))
	binary.LittleEndian.PutUint64(attr[32:], uint64(uintptr(unsafe.Pointer(&logBuf[0]))))
	fd, err := bpfSyscall(bpfProgLoad, unsafe.Pointer(&attr[0]), uintptr(len(attr)))
	runtime.KeepAlive(insns)
	runtime.KeepAlive(licBytes)
	runtime.KeepAlive(logBuf)
	if err != nil {
		end := 0
		for end < len(logBuf) && logBuf[end] != 0 {
			end++
		}
		if end > 0 {
			start := max(0, end-1536)
			return -1, fmt.Errorf("bpf prog load: %w: %s", err, string(logBuf[start:end]))
		}
		return -1, fmt.Errorf("bpf prog load: %w", err)
	}
	return fd, nil
}

func bpfAttachXDP(progFD, ifindex int, flags uint32) (int, error) {
	var attr [64]byte
	binary.LittleEndian.PutUint32(attr[0:], uint32(progFD))
	binary.LittleEndian.PutUint32(attr[4:], uint32(ifindex))
	binary.LittleEndian.PutUint32(attr[8:], bpfAttachTypeXDP)
	binary.LittleEndian.PutUint32(attr[12:], flags)
	return bpfSyscall(bpfLinkCreate, unsafe.Pointer(&attr[0]), uintptr(len(attr)))
}

func ifaceTXQueues(name string) int {
	entries, err := os.ReadDir("/sys/class/net/" + name + "/queues")
	if err != nil {
		return 1
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tx-") {
			n++
		}
	}
	return n
}

func findExternalInterface(nodeAddrs []netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	want := make(map[netip.Addr]bool, len(nodeAddrs))
	for _, a := range nodeAddrs {
		want[a.Unmap()] = true
	}
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && want[addr.Unmap()] {
				return iface, nil
			}
		}
	}
	return nil, fmt.Errorf("no non-loopback interface matches NTP node addresses")
}

func taiUTCOffset() (time.Duration, error) {
	var r1, tai, r2 unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &r1); err != nil {
		return 0, err
	}
	if err := unix.ClockGettime(unix.CLOCK_TAI, &tai); err != nil {
		return 0, err
	}
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &r2); err != nil {
		return 0, err
	}
	r1ns := r1.Sec*1e9 + r1.Nsec
	r2ns := r2.Sec*1e9 + r2.Nsec
	tains := tai.Sec*1e9 + tai.Nsec
	mid := r1ns + (r2ns-r1ns)/2
	return time.Duration(tains - mid), nil
}

func monotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}

func randomOddSeed() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.LittleEndian.Uint64(b[:])
	if v == 0 {
		v = 0x9E3779B97F4A7C15
	}
	return v | 1
}

func dropXDPCaps(logger *slog.Logger) {
	for _, capNum := range []int{unix.CAP_BPF, unix.CAP_NET_ADMIN} {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capNum), 0, 0, 0)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		logger.Warn("capget failed when dropping XDP capabilities", "error", err)
		return
	}
	clearCap := func(c int) {
		idx := c / 32
		mask := uint32(1) << (c % 32)
		data[idx].Effective &^= mask
		data[idx].Permitted &^= mask
		data[idx].Inheritable &^= mask
	}
	clearCap(unix.CAP_BPF)
	clearCap(unix.CAP_NET_ADMIN)
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		logger.Warn("capset failed when dropping XDP capabilities", "error", err)
	}
}

func startXDP(logger *slog.Logger, cfg Config) (*xdpFastPath, error) {
	if !cfg.XDP {
		return nil, nil
	}
	iface, err := findExternalInterface(cfg.Addrs)
	if err != nil {
		return nil, err
	}
	// Anycast service addresses are those NOT assigned to the external interface (they live on lo).
	extAddrs := make(map[netip.Addr]bool)
	if ifa, err := iface.Addrs(); err == nil {
		for _, a := range ifa {
			if ipNet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					extAddrs[addr.Unmap()] = true
				}
			}
		}
	}
	var v4, v6 netip.Addr
	for _, a := range cfg.Addrs {
		u := a.Unmap()
		if extAddrs[u] {
			continue
		}
		if u.Is4() && !v4.IsValid() {
			v4 = u
		} else if u.Is6() && !v6.IsValid() {
			v6 = u
		}
	}
	if !v4.IsValid() && !v6.IsValid() {
		return nil, fmt.Errorf("xdp: no anycast NTP addresses found")
	}

	spec, err := parseBPFELF(xdpELF)
	if err != nil {
		return nil, err
	}
	mapFDs := make(map[string]int, len(spec.Maps))
	closeMaps := func() {
		for _, fd := range mapFDs {
			syscall.Close(fd)
		}
	}
	for _, m := range spec.Maps {
		fd, err := bpfCreateMap(m)
		if err != nil {
			closeMaps()
			return nil, fmt.Errorf("create map %s: %w", m.Name, err)
		}
		mapFDs[m.Name] = fd
	}
	if err := applyBPFRelocs(spec.Insns, spec.Relocs, mapFDs); err != nil {
		closeMaps()
		return nil, err
	}
	progFD, err := bpfLoadXDP(spec.Insns, spec.License)
	if err != nil {
		closeMaps()
		return nil, err
	}

	txQueues := ifaceTXQueues(iface.Name)
	var (
		mode   string
		linkFD int
	)
	if txQueues >= 2 {
		mode = "native"
		linkFD, err = bpfAttachXDP(progFD, iface.Index, xdpFlagsDRVMode)
	}
	if txQueues < 2 || err != nil {
		mode = "generic"
		linkFD, err = bpfAttachXDP(progFD, iface.Index, xdpFlagsSKBMode)
		if err != nil {
			syscall.Close(progFD)
			closeMaps()
			return nil, fmt.Errorf("attach xdp on %s: %w", iface.Name, err)
		}
	}

	numCPU, err := possibleCPUs()
	if err != nil {
		syscall.Close(linkFD)
		syscall.Close(progFD)
		closeMaps()
		return nil, fmt.Errorf("xdp: possible cpus: %w", err)
	}

	dropXDPCaps(logger)

	x := &xdpFastPath{
		logger:      logger,
		iface:       iface.Name,
		mode:        mode,
		v4Addr:      v4,
		v6Addr:      v6,
		port:        cfg.Port,
		numCPU:      numCPU,
		rlSeed:      randomOddSeed(),
		progFD:      progFD,
		linkFD:      linkFD,
		cfgFD:       mapFDs["cfg_map"],
		statsFD:     mapFDs["stats_map"],
		rlFD:        mapFDs["rl_map"],
		sampleFD:    mapFDs["sample_map"],
		sampleSeqFD: mapFDs["sample_seq_map"],
	}
	logger.Info("NTP XDP fast path attached", "iface", iface.Name, "mode", mode, "v4", v4, "v6", v6, "cpus", numCPU)
	return x, nil
}

func possibleCPUs() (int, error) {
	raw, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 0, err
	}
	return parseCPUListCount(string(raw))
}

func (x *xdpFastPath) readStatLocked(statKey uint32) (uint64, bool) {
	buf := make([]byte, x.numCPU*xdpStatValueSize)
	key := new(uint32)
	*key = statKey
	if err := bpfLookupElem(x.statsFD, unsafe.Pointer(key), unsafe.Pointer(&buf[0])); err != nil {
		return 0, false
	}
	var sum uint64
	for cpu := range x.numCPU {
		sum += binary.LittleEndian.Uint64(buf[cpu*xdpStatValueSize:])
	}
	runtime.KeepAlive(buf)
	return sum, true
}

func (x *xdpFastPath) readStatsLocked() xdpStats {
	reqs, ok0 := x.readStatLocked(0)
	reps, ok1 := x.readStatLocked(1)
	lim, ok2 := x.readStatLocked(2)
	inv, ok3 := x.readStatLocked(3)
	if !ok0 || !ok1 || !ok2 || !ok3 {
		return x.closedStats
	}
	return xdpStats{requests: reqs, replies: reps, limited: lim, invalid: inv}
}

func (x *xdpFastPath) Close() {
	if x == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	x.closedStats = x.readStatsLocked()
	x.closed = true
	syscall.Close(x.linkFD)
	syscall.Close(x.progFD)
	syscall.Close(x.cfgFD)
	syscall.Close(x.statsFD)
	syscall.Close(x.rlFD)
	syscall.Close(x.sampleFD)
	syscall.Close(x.sampleSeqFD)
}

func (x *xdpFastPath) syncConfig(st Status) {
	if x == nil {
		return
	}
	off, err := taiUTCOffset()
	if err != nil {
		return
	}
	mono, err := monotonicNS()
	if err != nil {
		return
	}
	val := new([xdpCfgSize]byte)
	*val = encodeXDPConfig(xdpConfigData{
		Enabled:      true,
		Status:       st,
		Port:         x.port,
		V4Addr:       x.v4Addr,
		V6Addr:       x.v6Addr,
		TAIOffset:    off,
		RLInterval:   ratelimit.DefaultInterval,
		RLSlack:      ratelimit.DefaultInterval * (ratelimit.DefaultBurst - 1),
		LastUpdateNS: mono,
		RLSeed:       x.rlSeed,
	})
	key := new(uint32)
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	if err := bpfUpdateElem(x.cfgFD, unsafe.Pointer(key), unsafe.Pointer(&val[0])); err != nil {
		x.logger.Warn("xdp config update failed", "error", err)
	}
	runtime.KeepAlive(val)
}

func (x *xdpFastPath) stats() xdpStats {
	if x == nil {
		return xdpStats{}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return x.closedStats
	}
	return x.readStatsLocked()
}

func (x *xdpFastPath) drainSamples(s *Server, now time.Time) {
	if x == nil {
		return
	}
	db := s.geo.Load()
	if db == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	zero := new(uint32)
	curSeq := new(uint64)
	if err := bpfLookupElem(x.sampleSeqFD, unsafe.Pointer(zero), unsafe.Pointer(curSeq)); err != nil {
		return
	}
	if *curSeq <= x.lastSeq {
		return
	}
	start := x.lastSeq + 1
	if *curSeq-start >= xdpSampleSlots {
		start = *curSeq - xdpSampleSlots + 1
	}
	idx := new(uint32)
	raw := new([xdpSampleSize]byte)
	for seq := start; seq <= *curSeq; seq++ {
		*idx = uint32(seq & (xdpSampleSlots - 1))
		if err := bpfLookupElem(x.sampleFD, unsafe.Pointer(idx), unsafe.Pointer(&raw[0])); err != nil {
			continue
		}
		if binary.LittleEndian.Uint64(raw[0:8]) != seq {
			continue
		}
		var addr netip.Addr
		switch raw[8] {
		case 4:
			addr = netip.AddrFrom4([4]byte(raw[16:20]))
		case 6:
			addr = netip.AddrFrom16([16]byte(raw[16:32]))
		default:
			continue
		}
		if info, ok := db.Lookup(addr); ok {
			s.tally.addWeighted(info, now, xdpSampleStride)
		}
	}
	x.lastSeq = *curSeq
}

func (x *xdpFastPath) Run(ctx context.Context, s *Server) {
	if x == nil {
		return
	}
	defer x.Close()
	x.syncConfig(s.status(time.Now()))
	cfgTicker := time.NewTicker(time.Second)
	defer cfgTicker.Stop()
	sampleTicker := time.NewTicker(250 * time.Millisecond)
	defer sampleTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-cfgTicker.C:
			x.syncConfig(s.status(now))
		case now := <-sampleTicker.C:
			x.drainSamples(s, now)
		}
	}
}
