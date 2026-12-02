//go:build linux && (amd64 || arm64)

package memcache

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/elastic/go-perf"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

type fakePerfEvent struct {
	attr       perf.Attr
	cpu        int
	progFD     uint32
	enabled    bool
	disabled   bool
	closed     bool
	setBPFErr  error
	enableErr  error
	disableErr error
	closeErr   error
}

func (f *fakePerfEvent) SetBPF(fd uint32) error {
	f.progFD = fd
	return f.setBPFErr
}

func (f *fakePerfEvent) Enable() error {
	if f.enableErr != nil {
		return f.enableErr
	}
	f.enabled = true
	return nil
}

func (f *fakePerfEvent) Disable() error {
	f.disabled = true
	return f.disableErr
}

func (f *fakePerfEvent) Close() error {
	f.closed = true
	return f.closeErr
}

type fakeHarness struct {
	cpus           []int
	openEvents     []*fakePerfEvent
	loadedBPFNames []string
	bpfOpened      atomic.Int64
	bpfClosed      atomic.Int64
	openHook       func(attr *perf.Attr, cpu int) (*fakePerfEvent, error)
}

func (h *fakeHarness) backend() *probeBackend {
	return &probeBackend{
		onlineCPUs: func() ([]int, error) {
			return h.cpus, nil
		},
		loadBPF: func(_ *tracer.ProbeContext, ev perfEventSpec, _ int64) (uint32, func() error, error) {
			h.loadedBPFNames = append(h.loadedBPFNames, ev.name)
			fd := uint32(h.bpfOpened.Add(1))
			return fd, func() error {
				h.bpfClosed.Add(1)
				return nil
			}, nil
		},
		openPerf: func(attr *perf.Attr, cpu int) (perfEventHandle, error) {
			if h.openHook != nil {
				ev, err := h.openHook(attr, cpu)
				if err != nil {
					return nil, err
				}
				h.openEvents = append(h.openEvents, ev)
				return ev, nil
			}
			ev := &fakePerfEvent{attr: *attr, cpu: cpu}
			h.openEvents = append(h.openEvents, ev)
			return ev, nil
		},
	}
}

func (h *fakeHarness) assertAllClosed(t *testing.T) {
	t.Helper()
	if h.bpfOpened.Load() != h.bpfClosed.Load() {
		t.Fatalf("BPF cleanups = %d, opened = %d", h.bpfClosed.Load(), h.bpfOpened.Load())
	}
	for i, ev := range h.openEvents {
		if !ev.disabled || !ev.closed {
			t.Fatalf("perf event %d (cpu=%d, type=%d, cfg=%#x) not cleanly closed: disabled=%v closed=%v",
				i, ev.cpu, ev.attr.Type, ev.attr.Config, ev.disabled, ev.closed)
		}
	}
}

func TestLoadAllDefaultEvents(t *testing.T) {
	h := &fakeHarness{cpus: []int{0, 1}}
	p := &memcacheProbe{cfg: createDefaultConfig(), backend: h.backend()}

	if err := p.Load(context.Background(), nil, nil); err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(p.probes) != 5 {
		t.Fatalf("len(probes) = %d, want 5", len(p.probes))
	}
	if len(h.openEvents) != 10 {
		t.Fatalf("len(openEvents) = %d, want 10 (5 events * 2 CPUs)", len(h.openEvents))
	}

	var sawHW, sawCache int
	for _, ev := range h.openEvents {
		if !ev.attr.Options.Freq || ev.attr.Sample != defaultFreq {
			t.Fatalf("unexpected sampling attr: freq=%v sample=%d", ev.attr.Options.Freq, ev.attr.Sample)
		}
		if !ev.enabled {
			t.Fatalf("expected perf event enabled on cpu %d", ev.cpu)
		}
		switch ev.attr.Type {
		case perf.HardwareEvent:
			sawHW++
		case perf.HardwareCacheEvent:
			sawCache++
		default:
			t.Fatalf("unexpected perf event type %v", ev.attr.Type)
		}
	}
	if sawHW != 2 || sawCache != 8 {
		t.Fatalf("event type counts: hw=%d cache=%d, want hw=2 cache=8", sawHW, sawCache)
	}

	if err := p.Unload(); err != nil {
		t.Fatalf("Unload() error: %v", err)
	}
	h.assertAllClosed(t)
}

func TestLoadLLCFallbackToCacheMisses(t *testing.T) {
	for name, errno := range map[string]error{
		"ENOENT":     syscall.ENOENT,
		"EOPNOTSUPP": syscall.EOPNOTSUPP,
	} {
		t.Run(name, func(t *testing.T) {
			llcSpec, _ := lookupEvent(eventLLCLoadMisses)
			cacheMissSpec, _ := lookupEvent(eventCacheMisses)

			h := &fakeHarness{cpus: []int{0, 1}}
			h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
				if attr.Type == perf.EventType(llcSpec.eventType) && attr.Config == llcSpec.config {
					return nil, errno
				}
				return &fakePerfEvent{attr: *attr, cpu: cpu}, nil
			}

			p := &memcacheProbe{
				cfg:     &Config{Event: []string{eventLLCLoadMisses, "branch-misses"}},
				backend: h.backend(),
			}
			if err := p.Load(context.Background(), nil, nil); err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			if len(p.probes) != 2 {
				t.Fatalf("len(probes) = %d, want 2", len(p.probes))
			}

			wantBPF := []string{eventLLCLoadMisses, eventCacheMisses, "branch-misses"}
			if !slices.Equal(h.loadedBPFNames, wantBPF) {
				t.Fatalf("loaded BPF names = %v, want %v", h.loadedBPFNames, wantBPF)
			}
			// The failed LLC-load-misses BPF collection must already be closed.
			if h.bpfClosed.Load() != 1 {
				t.Fatalf("bpfClosed = %d, want 1", h.bpfClosed.Load())
			}

			var sawFallback bool
			for _, ev := range h.openEvents {
				if ev.attr.Type == perf.EventType(cacheMissSpec.eventType) && ev.attr.Config == cacheMissSpec.config {
					sawFallback = true
				}
			}
			if !sawFallback {
				t.Fatalf("expected cache-misses fallback event to be opened")
			}

			if err := p.Unload(); err != nil {
				t.Fatalf("Unload() error: %v", err)
			}
			h.assertAllClosed(t)
		})
	}
}

func TestLoadLLCFallbackSkippedWhenCacheMissesConfigured(t *testing.T) {
	llcSpec, _ := lookupEvent(eventLLCLoadMisses)
	h := &fakeHarness{cpus: []int{0}}
	h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
		if attr.Type == perf.EventType(llcSpec.eventType) && attr.Config == llcSpec.config {
			return nil, syscall.ENOENT
		}
		return &fakePerfEvent{attr: *attr, cpu: cpu}, nil
	}

	p := &memcacheProbe{
		cfg:     &Config{Event: []string{eventLLCLoadMisses, eventCacheMisses}},
		backend: h.backend(),
	}
	if err := p.Load(context.Background(), nil, nil); err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(p.probes) != 1 {
		t.Fatalf("len(probes) = %d, want 1 (no duplicate cache-misses)", len(p.probes))
	}
	if err := p.Unload(); err != nil {
		t.Fatalf("Unload() error: %v", err)
	}
	h.assertAllClosed(t)
}

func TestLoadSkipsUnsupportedAndZeroEventsNoOp(t *testing.T) {
	for name, errno := range map[string]error{
		"ENOENT":     syscall.ENOENT,
		"EOPNOTSUPP": syscall.EOPNOTSUPP,
		"EACCES":     syscall.EACCES,
	} {
		t.Run(name, func(t *testing.T) {
			h := &fakeHarness{cpus: []int{0, 1}}
			h.openHook = func(_ *perf.Attr, _ int) (*fakePerfEvent, error) {
				return nil, errno
			}
			p := &memcacheProbe{cfg: createDefaultConfig(), backend: h.backend()}
			if err := p.Load(context.Background(), nil, nil); err != nil {
				t.Fatalf("Load() returned error %v, want nil no-op", err)
			}
			if len(p.probes) != 0 {
				t.Fatalf("len(probes) = %d, want 0", len(p.probes))
			}
			h.assertAllClosed(t)
		})
	}
}

func TestLoadPartialCPUFailureAndCleanup(t *testing.T) {
	t.Run("fatal error cleans up all prior events and partial CPUs", func(t *testing.T) {
		branchSpec, _ := lookupEvent("branch-misses")
		h := &fakeHarness{cpus: []int{0, 1, 2}}
		h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
			if attr.Type == perf.EventType(branchSpec.eventType) && attr.Config == branchSpec.config && cpu == 2 {
				return nil, syscall.ENOMEM
			}
			return &fakePerfEvent{attr: *attr, cpu: cpu}, nil
		}

		p := &memcacheProbe{
			cfg:     &Config{Event: []string{"L1-dcache-load-misses", "branch-misses"}},
			backend: h.backend(),
		}
		err := p.Load(context.Background(), nil, nil)
		if !errors.Is(err, syscall.ENOMEM) {
			t.Fatalf("Load() error = %v, want ENOMEM", err)
		}
		if len(p.probes) != 0 {
			t.Fatalf("len(probes) = %d, want 0 after failed Load", len(p.probes))
		}
		// 3 CPUs opened for L1-dcache-load-misses + 2 CPUs for branch-misses before CPU 2 failed.
		if len(h.openEvents) != 5 {
			t.Fatalf("len(openEvents) = %d, want 5", len(h.openEvents))
		}
		h.assertAllClosed(t)
	})

	t.Run("skippable error on later CPU cleans up partial CPUs and continues", func(t *testing.T) {
		l1iSpec, _ := lookupEvent("L1-icache-load-misses")
		h := &fakeHarness{cpus: []int{0, 1}}
		h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
			if attr.Type == perf.EventType(l1iSpec.eventType) && attr.Config == l1iSpec.config && cpu == 1 {
				return nil, syscall.EOPNOTSUPP
			}
			return &fakePerfEvent{attr: *attr, cpu: cpu}, nil
		}

		p := &memcacheProbe{
			cfg:     &Config{Event: []string{"L1-icache-load-misses", "branch-misses"}},
			backend: h.backend(),
		}
		if err := p.Load(context.Background(), nil, nil); err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if len(p.probes) != 1 {
			t.Fatalf("len(probes) = %d, want 1", len(p.probes))
		}
		// CPU 0 of L1-icache-load-misses must already be closed.
		if !h.openEvents[0].closed || !h.openEvents[0].disabled {
			t.Fatalf("expected partial CPU 0 event to be closed on skip")
		}
		if err := p.Unload(); err != nil {
			t.Fatalf("Unload() error: %v", err)
		}
		h.assertAllClosed(t)
	})
}

// scalePeriodGo mirrors scale_period() in bpf/memcache.ebpf.c so boundary and
// overflow behavior is verified under go test.
func scalePeriodGo(period, enabled, running uint64) uint64 {
	if running == 0 || enabled <= running {
		return period
	}
	whole := enabled / running
	rem := enabled % running
	if running>>48 != 0 {
		rem >>= 16
		running >>= 16
	}
	if running>>32 != 0 {
		rem >>= 16
		running >>= 16
	}
	frac := (rem << 32) / running
	return period*whole + (period>>32)*frac + (((period & 0xffffffff) * frac) >> 32)
}

func TestScalePeriodMath(t *testing.T) {
	tests := map[string]struct {
		period  uint64
		enabled uint64
		running uint64
		wantMin uint64
		wantMax uint64
	}{
		"zero running":        {period: 1000, enabled: 500, running: 0, wantMin: 1000, wantMax: 1000},
		"enabled eq running":  {period: 1000, enabled: 500, running: 500, wantMin: 1000, wantMax: 1000},
		"enabled lt running":  {period: 1000, enabled: 400, running: 500, wantMin: 1000, wantMax: 1000},
		"2x mux exact":        {period: 1000, enabled: 200_000_000, running: 100_000_000, wantMin: 2000, wantMax: 2000},
		"5-on-4 mux 1.25x":    {period: 10000, enabled: 125_000_000, running: 100_000_000, wantMin: 12500, wantMax: 12500},
		"running above 2^32":  {period: 1_000_000, enabled: (1 << 35) + (1 << 34), running: 1 << 35, wantMin: 1_499_999, wantMax: 1_500_001},
		"running above 2^48":  {period: 1_000_000, enabled: (1 << 50) + (1 << 49), running: 1 << 50, wantMin: 1_499_999, wantMax: 1_500_001},
		"maxCount 8x no wrap": {period: maxCount, enabled: 800_000_000, running: 100_000_000, wantMin: maxCount * 8, wantMax: maxCount * 8},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := scalePeriodGo(tc.period, tc.enabled, tc.running)
			if got < tc.wantMin || got > tc.wantMax {
				t.Fatalf("scalePeriodGo(%d, %d, %d) = %d, want [%d, %d]",
					tc.period, tc.enabled, tc.running, got, tc.wantMin, tc.wantMax)
			}
			if got > math.MaxInt64 {
				t.Fatalf("scalePeriodGo(%d, %d, %d) = %d overflows int64",
					tc.period, tc.enabled, tc.running, got)
			}
		})
	}
}

func TestLoadBPFSetupErrorsAreFatal(t *testing.T) {
	t.Run("verifier EACCES unwinds prior events", func(t *testing.T) {
		h := &fakeHarness{cpus: []int{0, 1}}
		b := h.backend()
		origLoadBPF := b.loadBPF
		b.loadBPF = func(probeCtx *tracer.ProbeContext, ev perfEventSpec, period int64) (uint32, func() error, error) {
			if ev.name == "branch-misses" {
				return 0, nil, errors.Join(errors.New("verifier rejected"), syscall.EACCES)
			}
			return origLoadBPF(probeCtx, ev, period)
		}

		p := &memcacheProbe{
			cfg:     &Config{Event: []string{"L1-dcache-load-misses", "branch-misses"}},
			backend: b,
		}
		err := p.Load(context.Background(), nil, nil)
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("Load() error = %v, want fatal EACCES", err)
		}
		if len(p.probes) != 0 {
			t.Fatalf("len(probes) = %d, want 0", len(p.probes))
		}
		h.assertAllClosed(t)
	})

	t.Run("BPF ENOENT on LLC-load-misses does not trigger fallback", func(t *testing.T) {
		h := &fakeHarness{cpus: []int{0}}
		b := h.backend()
		b.loadBPF = func(_ *tracer.ProbeContext, ev perfEventSpec, _ int64) (uint32, func() error, error) {
			h.loadedBPFNames = append(h.loadedBPFNames, ev.name)
			return 0, nil, syscall.ENOENT
		}

		p := &memcacheProbe{
			cfg:     &Config{Event: []string{eventLLCLoadMisses}},
			backend: b,
		}
		err := p.Load(context.Background(), nil, nil)
		if !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("Load() error = %v, want fatal ENOENT", err)
		}
		if !slices.Equal(h.loadedBPFNames, []string{eventLLCLoadMisses}) {
			t.Fatalf("loadedBPFNames = %v, want only [%s]", h.loadedBPFNames, eventLLCLoadMisses)
		}
	})
}

func TestLoadFatalRollbackPreservesCleanupErrors(t *testing.T) {
	errTrampoline := errors.New("trampoline close failed")
	errPerfClose := errors.New("perf close failed")
	branchSpec, _ := lookupEvent("branch-misses")

	h := &fakeHarness{cpus: []int{0, 1}}
	b := h.backend()
	origLoadBPF := b.loadBPF
	b.loadBPF = func(probeCtx *tracer.ProbeContext, ev perfEventSpec, period int64) (uint32, func() error, error) {
		fd, cleanup, err := origLoadBPF(probeCtx, ev, period)
		if err != nil || ev.name != "branch-misses" {
			return fd, cleanup, err
		}
		return fd, func() error {
			_ = cleanup()
			return errTrampoline
		}, nil
	}
	h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
		ev := &fakePerfEvent{attr: *attr, cpu: cpu}
		if attr.Type == perf.EventType(branchSpec.eventType) && attr.Config == branchSpec.config && cpu == 1 {
			ev.enableErr = syscall.EIO
			ev.closeErr = errPerfClose
		}
		return ev, nil
	}

	p := &memcacheProbe{
		cfg:     &Config{Event: []string{"L1-dcache-load-misses", "branch-misses"}},
		backend: b,
	}
	err := p.Load(context.Background(), nil, nil)
	if !errors.Is(err, syscall.EIO) || !errors.Is(err, errTrampoline) || !errors.Is(err, errPerfClose) {
		t.Fatalf("Load() error = %v, want EIO + trampoline + perf close errors", err)
	}
	h.assertAllClosed(t)
}

func TestLoadFailedRollbackBlocksFallbackAndSkip(t *testing.T) {
	errClose := errors.New("cpu0 perf close failed")
	llcSpec, _ := lookupEvent(eventLLCLoadMisses)

	h := &fakeHarness{cpus: []int{0, 1}}
	h.openHook = func(attr *perf.Attr, cpu int) (*fakePerfEvent, error) {
		if attr.Type == perf.EventType(llcSpec.eventType) && attr.Config == llcSpec.config {
			if cpu == 0 {
				return &fakePerfEvent{attr: *attr, cpu: cpu, closeErr: errClose}, nil
			}
			return nil, syscall.EOPNOTSUPP
		}
		return &fakePerfEvent{attr: *attr, cpu: cpu}, nil
	}

	p := &memcacheProbe{
		cfg:     &Config{Event: []string{"L1-dcache-load-misses", eventLLCLoadMisses}},
		backend: h.backend(),
	}
	err := p.Load(context.Background(), nil, nil)
	if !errors.Is(err, syscall.EOPNOTSUPP) || !errors.Is(err, errClose) {
		t.Fatalf("Load() error = %v, want EOPNOTSUPP + rollback close error", err)
	}
	if len(p.probes) != 0 {
		t.Fatalf("len(probes) = %d, want 0 after failed rollback", len(p.probes))
	}
	if slices.Contains(h.loadedBPFNames, eventCacheMisses) {
		t.Fatalf("loadedBPFNames = %v, must not load cache-misses fallback after failed rollback", h.loadedBPFNames)
	}
	h.assertAllClosed(t)
}

func TestNewFactory(t *testing.T) {
	f := NewFactory()
	if f.Type() != Type {
		t.Fatalf("Type() = %v, want %v", f.Type(), Type)
	}
	cfg, ok := f.CreateDefaultConfig().(*Config)
	if !ok || len(cfg.Event) != 5 {
		t.Fatalf("CreateDefaultConfig() = %#v, want 5 default events", cfg)
	}
}

func TestNoBPFPrintk(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "bpf", "memcache.ebpf.c"))
	if err != nil {
		t.Fatalf("read bpf/memcache.ebpf.c: %v", err)
	}
	if strings.Contains(string(src), "bpf_printk") {
		t.Fatalf("bpf/memcache.ebpf.c must not call bpf_printk on the hot path")
	}
}
