package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var marker = []byte("\xab\xcd\xefMaxMind.com")

const (
	typeExtended = 0
	typePointer  = 1
	typeString   = 2
	typeDouble   = 3
	typeBytes    = 4
	typeUint16   = 5
	typeUint32   = 6
	typeMap      = 7
	typeInt32    = 8
	typeUint64   = 9
	typeUint128  = 10
	typeArray    = 11
	typeBool     = 14
	typeFloat    = 15

	maxDepth        = 16
	maxCacheEntries = 65536
)

type Info struct {
	Country string
	ASN     uint32
	Name    string
}

type DB struct {
	data       []byte
	mapped     bool
	tree       []byte
	section    []byte
	nodes      uint32
	recordSize uint32
	ipv4Start  uint32
	ipVersion  uint64

	mu    sync.RWMutex
	cache map[uint32]Info
}

func Open(path string) (*DB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < int64(len(marker)) || st.Size() > math.MaxInt32 {
		return nil, fmt.Errorf("%s: %d bytes is not a MaxMind database", path, st.Size())
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	db, err := parse(data)
	if err != nil {
		syscall.Munmap(data)
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	db.mapped = true
	return db, nil
}

func (db *DB) Close() error {
	if db.mapped {
		db.mapped = false
		return syscall.Munmap(db.data)
	}
	return nil
}

func parse(data []byte) (*DB, error) {
	at := bytes.LastIndex(data, marker)
	if at < 0 {
		return nil, errors.New("metadata marker not found")
	}
	meta := data[at+len(marker):]
	v, _, err := decode(meta, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("metadata is not a map")
	}
	nodes, ok1 := uintOf(m["node_count"])
	record, ok2 := uintOf(m["record_size"])
	version, ok3 := uintOf(m["ip_version"])
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("metadata lacks node_count, record_size or ip_version")
	}
	if record != 24 && record != 28 && record != 32 {
		return nil, fmt.Errorf("record size %d is not supported", record)
	}
	treeSize := nodes * record / 4
	if treeSize+16 > uint64(at) {
		return nil, errors.New("search tree is larger than the file")
	}
	db := &DB{
		data:       data,
		tree:       data[:treeSize],
		section:    data[treeSize+16 : at],
		nodes:      uint32(nodes),
		recordSize: uint32(record),
		ipVersion:  version,
		cache:      make(map[uint32]Info),
	}
	if version == 6 {
		node := uint32(0)
		for i := 0; i < 96 && node < db.nodes; i++ {
			node = db.record(node, 0)
		}
		db.ipv4Start = node
	}
	return db, nil
}

func uintOf(v any) (uint64, bool) {
	switch x := v.(type) {
	case uint64:
		return x, true
	case int64:
		return uint64(x), x >= 0
	}
	return 0, false
}

func (db *DB) record(node uint32, bit uint32) uint32 {
	switch db.recordSize {
	case 24:
		o := node*6 + bit*3
		b := db.tree[o : o+3]
		return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	case 28:
		o := node * 7
		b := db.tree[o : o+7]
		if bit == 0 {
			return uint32(b[3]&0xf0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	default:
		o := node*8 + bit*4
		return binary.BigEndian.Uint32(db.tree[o : o+4])
	}
}

func (db *DB) Lookup(a netip.Addr) (Info, bool) {
	a = a.Unmap()
	var ip []byte
	node := uint32(0)
	if a.Is4() {
		b := a.As4()
		ip = b[:]
		if db.ipVersion == 6 {
			node = db.ipv4Start
		}
	} else {
		if db.ipVersion != 6 {
			return Info{}, false
		}
		b := a.As16()
		ip = b[:]
	}
	for i := 0; i < len(ip)*8 && node < db.nodes; i++ {
		node = db.record(node, uint32(ip[i>>3]>>(7-uint(i&7))&1))
	}
	if node <= db.nodes {
		return Info{}, false
	}
	offset := node - db.nodes - 16
	db.mu.RLock()
	info, ok := db.cache[offset]
	db.mu.RUnlock()
	if ok {
		return info, info != Info{}
	}
	v, _, err := decode(db.section, int(offset), 0)
	if err == nil {
		if m, isMap := v.(map[string]any); isMap {
			info = infoOf(m)
		}
	}
	db.mu.Lock()
	if len(db.cache) < maxCacheEntries {
		db.cache[offset] = info
	}
	db.mu.Unlock()
	return info, info != Info{}
}

func infoOf(m map[string]any) Info {
	var info Info
	if s, ok := m["country_code"].(string); ok {
		info.Country = strings.ToUpper(s)
	} else if c, ok := m["country"].(map[string]any); ok {
		if s, ok := c["iso_code"].(string); ok {
			info.Country = strings.ToUpper(s)
		}
	}
	switch x := m["asn"].(type) {
	case string:
		if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(x), "AS"), 10, 32); err == nil {
			info.ASN = uint32(n)
		}
	case uint64:
		info.ASN = uint32(x)
	}
	if x, ok := m["autonomous_system_number"].(uint64); ok && info.ASN == 0 {
		info.ASN = uint32(x)
	}
	for _, key := range []string{"as_name", "autonomous_system_organization"} {
		if s, ok := m[key].(string); ok && info.Name == "" {
			info.Name = s
		}
	}
	return info
}

var errShort = errors.New("data section is truncated")

func decode(b []byte, off int, depth int) (any, int, error) {
	if depth > maxDepth {
		return nil, 0, errors.New("data nested too deeply")
	}
	if off < 0 || off >= len(b) {
		return nil, 0, errShort
	}
	ctrl := b[off]
	off++
	kind := int(ctrl >> 5)
	if kind == typePointer {
		size := int(ctrl>>3) & 3
		need := size + 1
		if off+need > len(b) {
			return nil, 0, errShort
		}
		v := int(ctrl & 7)
		var p int
		switch size {
		case 0:
			p = v<<8 | int(b[off])
		case 1:
			p = (v<<16 | int(b[off])<<8 | int(b[off+1])) + 2048
		case 2:
			p = (v<<24 | int(b[off])<<16 | int(b[off+1])<<8 | int(b[off+2])) + 526336
		default:
			p = int(binary.BigEndian.Uint32(b[off : off+4]))
		}
		val, _, err := decode(b, p, depth+1)
		return val, off + need, err
	}
	if kind == typeExtended {
		if off >= len(b) {
			return nil, 0, errShort
		}
		kind = 7 + int(b[off])
		off++
	}
	size := int(ctrl & 0x1f)
	if size >= 29 {
		n := size - 28
		if off+n > len(b) {
			return nil, 0, errShort
		}
		switch n {
		case 1:
			size = 29 + int(b[off])
		case 2:
			size = 285 + (int(b[off])<<8 | int(b[off+1]))
		default:
			size = 65821 + (int(b[off])<<16 | int(b[off+1])<<8 | int(b[off+2]))
		}
		off += n
	}
	switch kind {
	case typeMap:
		m := make(map[string]any, size)
		for i := 0; i < size; i++ {
			k, next, err := decode(b, off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, 0, errors.New("map key is not a string")
			}
			v, after, err := decode(b, next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[key] = v
			off = after
		}
		return m, off, nil
	case typeArray:
		a := make([]any, 0, min(size, 64))
		for i := 0; i < size; i++ {
			v, next, err := decode(b, off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			a = append(a, v)
			off = next
		}
		return a, off, nil
	case typeBool:
		return size != 0, off, nil
	}
	if off+size > len(b) {
		return nil, 0, errShort
	}
	raw := b[off : off+size]
	off += size
	switch kind {
	case typeString:
		return string(raw), off, nil
	case typeBytes, typeUint128:
		return append([]byte(nil), raw...), off, nil
	case typeDouble:
		if size != 8 {
			return nil, 0, errors.New("double is not 8 bytes")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(raw)), off, nil
	case typeFloat:
		if size != 4 {
			return nil, 0, errors.New("float is not 4 bytes")
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(raw))), off, nil
	case typeUint16, typeUint32, typeUint64:
		if size > 8 {
			return nil, 0, errors.New("unsigned integer is too wide")
		}
		var u uint64
		for _, c := range raw {
			u = u<<8 | uint64(c)
		}
		return u, off, nil
	case typeInt32:
		if size > 4 {
			return nil, 0, errors.New("int32 is too wide")
		}
		var u uint32
		for _, c := range raw {
			u = u<<8 | uint32(c)
		}
		if size == 4 {
			return int64(int32(u)), off, nil
		}
		return int64(u), off, nil
	}
	return nil, 0, fmt.Errorf("data type %d is not supported", kind)
}
