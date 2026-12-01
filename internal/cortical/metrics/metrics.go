package metrics

import (
	"bufio"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

type Kind string

const (
	KindCounter Kind = "counter"
	KindGauge   Kind = "gauge"

	ContentType = "text/plain; version=0.0.4; charset=utf-8"
)

type Sample struct {
	Labels []string
	Value  float64
}

type Counter struct {
	labels []string
	n      atomic.Uint64
}

func (c *Counter) Inc() {
	c.n.Add(1)
}

func (c *Counter) Add(n uint64) {
	c.n.Add(n)
}

func (c *Counter) Value() uint64 {
	return c.n.Load()
}

type family struct {
	name   string
	help   string
	kind   Kind
	labels []string

	mu       sync.RWMutex
	counters map[string]*Counter
	collect  func() []Sample
}

type CounterVec struct {
	f *family
}

func (v *CounterVec) With(values ...string) *Counter {
	f := v.f
	fitted := make([]string, len(f.labels))
	copy(fitted, values)
	key := strings.Join(fitted, "\x00")
	f.mu.RLock()
	c := f.counters[key]
	f.mu.RUnlock()
	if c != nil {
		return c
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c = f.counters[key]; c == nil {
		c = &Counter{labels: fitted}
		f.counters[key] = c
	}
	return c
}

type Registry struct {
	mu       sync.RWMutex
	families map[string]*family
}

func New() *Registry {
	return &Registry{families: make(map[string]*family)}
}

var std = New()

func Default() *Registry {
	return std
}

func (r *Registry) family(kind Kind, name, help string, labels []string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.families[name]
	if f == nil {
		f = &family{name: name, help: help, kind: kind, labels: slices.Clone(labels), counters: make(map[string]*Counter)}
		r.families[name] = f
	}
	return f
}

func (r *Registry) Counter(name, help string, labels ...string) *CounterVec {
	return &CounterVec{f: r.family(KindCounter, name, help, labels)}
}

func (r *Registry) Collect(kind Kind, name, help string, labels []string, collect func() []Sample) {
	f := r.family(kind, name, help, labels)
	f.mu.Lock()
	f.collect = collect
	f.mu.Unlock()
}

func escape(value string) string {
	if !strings.ContainsAny(value, "\\\"\n") {
		return value
	}
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(value)
}

func format(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

type line struct {
	labels []string
	value  string
}

func (f *family) lines() []line {
	f.mu.RLock()
	collect := f.collect
	out := make([]line, 0, len(f.counters))
	for _, c := range f.counters {
		out = append(out, line{labels: c.labels, value: strconv.FormatUint(c.n.Load(), 10)})
	}
	f.mu.RUnlock()
	if collect != nil {
		for _, s := range collect() {
			fitted := make([]string, len(f.labels))
			copy(fitted, s.Labels)
			out = append(out, line{labels: fitted, value: format(s.Value)})
		}
	}
	slices.SortFunc(out, func(a, b line) int { return slices.Compare(a.labels, b.labels) })
	return out
}

func (r *Registry) Write(w io.Writer) error {
	r.mu.RLock()
	families := make([]*family, 0, len(r.families))
	for _, f := range r.families {
		families = append(families, f)
	}
	r.mu.RUnlock()
	slices.SortFunc(families, func(a, b *family) int { return strings.Compare(a.name, b.name) })

	out := bufio.NewWriter(w)
	for _, f := range families {
		lines := f.lines()
		if len(lines) == 0 {
			continue
		}
		out.WriteString("# HELP " + f.name + " " + strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(f.help) + "\n")
		out.WriteString("# TYPE " + f.name + " " + string(f.kind) + "\n")
		for _, l := range lines {
			out.WriteString(f.name)
			for i, name := range f.labels {
				if i == 0 {
					out.WriteByte('{')
				} else {
					out.WriteByte(',')
				}
				out.WriteString(name + `="` + escape(l.labels[i]) + `"`)
			}
			if len(f.labels) > 0 {
				out.WriteByte('}')
			}
			out.WriteString(" " + l.value + "\n")
		}
	}
	return out.Flush()
}

func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		r.Write(w)
	})
}
