package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"
	"strings"

	"github.com/corvad/warpstack/internal/cortical/sysupdate"
)

const userHZ = 100.0

type netDevStat struct {
	Iface   string
	RxBytes float64
	TxBytes float64
}

func readCPUStat(path string) (map[string]float64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			return nil, false
		}
		val := func(i int) float64 {
			if i >= len(fields) {
				return 0
			}
			v, err := strconv.ParseFloat(fields[i], 64)
			if err != nil {
				return 0
			}
			return v / userHZ
		}
		return map[string]float64{
			"user":    val(1) + val(2), // user + nice
			"system":  val(3),
			"idle":    val(4),
			"iowait":  val(5),
			"irq":     val(6),
			"softirq": val(7),
			"steal":   val(8),
		}, true
	}
	return nil, false
}

func readNetDev(path string) ([]netDevStat, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var out []netDevStat
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseFloat(fields[0], 64)
		tx, err2 := strconv.ParseFloat(fields[8], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, netDevStat{Iface: iface, RxBytes: rx, TxBytes: tx})
	}
	return out, len(out) > 0
}

func readSysupdateState(path string) sysupdate.State {
	data, err := os.ReadFile(path)
	if err != nil {
		return sysupdate.State{}
	}
	var st sysupdate.State
	_ = json.Unmarshal(data, &st)
	return st
}
