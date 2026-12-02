//go:build linux && (amd64 || arm64)

// Package memcache provides a OTel eBPF profiler extension probe to profile
// memory cache hits and misses.
package memcache

import (
	"context"
	"errors"
	"fmt"
	"syscall"

	cebpf "github.com/cilium/ebpf"
	"github.com/elastic/go-perf"
	"go.uber.org/zap"

	"go.opentelemetry.io/collector/component"

	"go.opentelemetry.io/ebpf-profiler/collector"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// Compile time check to make sure implementations satisfy the interfaces.
var (
	_ collector.ProbeExtension = (*memcacheProbe)(nil)
	_ tracer.Probe             = (*memcacheProbe)(nil)
)

const (
	eventLLCLoadMisses = "LLC-load-misses"
	eventCacheMisses   = "cache-misses"
)

type perfEventHandle interface {
	SetBPF(uint32) error
	Enable() error
	Disable() error
	Close() error
}

type probeBackend struct {
	onlineCPUs func() ([]int, error)
	openPerf   func(attr *perf.Attr, cpu int) (perfEventHandle, error)
	loadBPF    func(probeCtx *tracer.ProbeContext, ev perfEventSpec, period int64) (progFD uint32, cleanup func() error, err error)
}

func defaultBackend() probeBackend {
	return probeBackend{
		onlineCPUs: getOnlineCPUIDs,
		openPerf: func(attr *perf.Attr, cpu int) (perfEventHandle, error) {
			return perf.Open(attr, perf.AllThreads, cpu, nil)
		},
		loadBPF: loadEventBPF,
	}
}

type eventProbe struct {
	cleanup func() error
	events  []perfEventHandle
}

type memcacheProbe struct {
	cfg     *Config
	logger  *zap.Logger
	backend *probeBackend
	probes  []*eventProbe
}

func (mc *memcacheProbe) log() *zap.Logger {
	if mc.logger != nil {
		return mc.logger
	}
	return zap.NewNop()
}

func (mc *memcacheProbe) getBackend() probeBackend {
	if mc.backend != nil {
		return *mc.backend
	}
	return defaultBackend()
}

func (mc *memcacheProbe) Probe() tracer.Probe {
	return &memcacheProbe{
		cfg:     mc.cfg,
		logger:  mc.logger,
		backend: mc.backend,
	}
}

func (mc *memcacheProbe) Start(_ context.Context, _ component.Host) error {
	return nil
}

func (mc *memcacheProbe) Shutdown(_ context.Context) error {
	return nil
}

type perfOpenError struct {
	err error
}

func (e *perfOpenError) Error() string { return e.err.Error() }
func (e *perfOpenError) Unwrap() error { return e.err }

type rollbackError struct {
	err error
}

func (e *rollbackError) Error() string { return e.err.Error() }
func (e *rollbackError) Unwrap() error { return e.err }

func hasRollbackError(err error) bool {
	var rbErr *rollbackError
	return errors.As(err, &rbErr)
}

func isUnsupportedPerfError(err error) bool {
	if hasRollbackError(err) {
		return false
	}
	var openErr *perfOpenError
	if !errors.As(err, &openErr) {
		return false
	}
	return errors.Is(openErr.err, syscall.ENOENT) ||
		errors.Is(openErr.err, syscall.EOPNOTSUPP) ||
		errors.Is(openErr.err, syscall.EACCES)
}

func isFallbackEligibleError(err error) bool {
	if hasRollbackError(err) {
		return false
	}
	var openErr *perfOpenError
	if !errors.As(err, &openErr) {
		return false
	}
	return errors.Is(openErr.err, syscall.ENOENT) ||
		errors.Is(openErr.err, syscall.EOPNOTSUPP)
}

type loadParams struct {
	backend  probeBackend
	probeCtx *tracer.ProbeContext
	baseAttr perf.Attr
	period   int64
	cpus     []int
}

func (mc *memcacheProbe) Load(_ context.Context, _ tracer.ProbeRegistrar, probeCtx *tracer.ProbeContext) (retErr error) {
	// The profiler does not call Unload if Load fails, so release everything
	// that was acquired up to the point of failure.
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, mc.Unload())
		}
	}()

	backend := mc.getBackend()
	cpus, err := backend.onlineCPUs()
	if err != nil {
		return err
	}

	params := loadParams{
		backend:  backend,
		probeCtx: probeCtx,
		baseAttr: mc.buildBaseAttr(),
		period:   mc.samplePeriod(),
		cpus:     cpus,
	}

	configured := mc.cfg.events()
	hasCacheMisses := containsEvent(configured, eventCacheMisses)

	for _, ev := range configured {
		if err := mc.loadOneEvent(params, ev, &hasCacheMisses); err != nil {
			return err
		}
	}

	if len(mc.probes) == 0 {
		mc.log().Warn("no PMU events could be opened; memcache probe is a no-op")
	}

	return nil
}

func (mc *memcacheProbe) buildBaseAttr() perf.Attr {
	sample, freq := mc.cfg.sampling()
	return perf.Attr{
		Sample: sample,
		Options: perf.Options{
			Disabled:      true,
			ExcludeKernel: true,
			Freq:          freq,
		},
	}
}

func (mc *memcacheProbe) samplePeriod() int64 {
	sample, freq := mc.cfg.sampling()
	if freq {
		return 0
	}
	return int64(sample)
}

func containsEvent(events []perfEventSpec, name string) bool {
	for _, ev := range events {
		if ev.name == name {
			return true
		}
	}
	return false
}

func (mc *memcacheProbe) loadOneEvent(params loadParams, ev perfEventSpec, hasCacheMisses *bool) error {
	ep, err := loadEvent(params, ev)
	if err == nil {
		mc.probes = append(mc.probes, ep)
		return nil
	}

	if ev.name == eventLLCLoadMisses && !*hasCacheMisses && isFallbackEligibleError(err) {
		return mc.loadLLCFallback(params, ev.name, err, hasCacheMisses)
	}

	if isUnsupportedPerfError(err) {
		mc.log().Warn("PMU event unsupported; skipping",
			zap.String("event", ev.name),
			zap.Error(err),
		)
		return nil
	}

	return fmt.Errorf("event %s: %w", ev.name, err)
}

func (mc *memcacheProbe) loadLLCFallback(params loadParams, origName string, origErr error, hasCacheMisses *bool) error {
	fallbackEv, ok := lookupEvent(eventCacheMisses)
	if !ok {
		return nil
	}
	mc.log().Warn("PMU event unsupported; falling back to cache-misses",
		zap.String("event", origName),
		zap.String("fallback", fallbackEv.name),
		zap.Error(origErr),
	)

	ep, fbErr := loadEvent(params, fallbackEv)
	if fbErr == nil {
		*hasCacheMisses = true
		mc.probes = append(mc.probes, ep)
		return nil
	}
	if isUnsupportedPerfError(fbErr) {
		mc.log().Warn("fallback PMU event unsupported; skipping",
			zap.String("event", fallbackEv.name),
			zap.Error(fbErr),
		)
		return nil
	}
	return fmt.Errorf("event %s (fallback for %s): %w", fallbackEv.name, origName, fbErr)
}

func loadEvent(params loadParams, ev perfEventSpec) (_ *eventProbe, retErr error) {
	ep := &eventProbe{}
	defer func() {
		if retErr != nil {
			if closeErr := ep.close(); closeErr != nil {
				retErr = errors.Join(retErr, &rollbackError{err: closeErr})
			}
		}
	}()

	progFD, cleanup, err := params.backend.loadBPF(params.probeCtx, ev, params.period)
	if err != nil {
		return nil, err
	}
	ep.cleanup = cleanup

	attr := params.baseAttr
	attr.Type = perf.EventType(ev.eventType)
	attr.Config = ev.config

	for _, cpu := range params.cpus {
		perfEvent, err := openAndAttachCPU(params.backend, &attr, cpu, progFD)
		if err != nil {
			return nil, err
		}
		ep.events = append(ep.events, perfEvent)
	}

	return ep, nil
}

func openAndAttachCPU(backend probeBackend, attr *perf.Attr, cpu int, progFD uint32) (perfEventHandle, error) {
	perfEvent, err := backend.openPerf(attr, cpu)
	if err != nil {
		return nil, &perfOpenError{err: fmt.Errorf("failed to open perf event on CPU %d: %w", cpu, err)}
	}
	if err := perfEvent.SetBPF(progFD); err != nil {
		return nil, errors.Join(
			fmt.Errorf("failed to attach eBPF program to perf event: %w", err),
			perfEvent.Close(),
		)
	}
	if err := perfEvent.Enable(); err != nil {
		return nil, errors.Join(
			fmt.Errorf("failed to enable perf event on CPU %d: %w", cpu, err),
			perfEvent.Disable(),
			perfEvent.Close(),
		)
	}
	return perfEvent, nil
}

func loadEventBPF(probeCtx *tracer.ProbeContext, ev perfEventSpec, period int64) (_ uint32, _ func() error, retErr error) {
	sampleType := samples.SampleType{Type: ev.name, Unit: "count"}
	if period > 0 {
		sampleType.Period = &samples.Period{Type: ev.name, Unit: "count", Value: period}
	}
	ref, err := probeCtx.RegisterCollectTrampoline(&samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{sampleType},
		ReportValues: true,
		AppendValues: samples.AppendFirstContextValue,
	}, tracer.ProbePerfEvent)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, ref.Close())
		}
	}()

	coll, err := buildBPFCollection(ref)
	if err != nil {
		return 0, nil, err
	}

	prog := coll.Programs[memcacheProgReadPerfEventHook]
	cleanup := func() error {
		coll.Close()
		return ref.Close()
	}
	return uint32(prog.FD()), cleanup, nil
}

func buildBPFCollection(ref *tracer.CollectTrampolineRef) (*cebpf.Collection, error) {
	spec, err := loadMemcache()
	if err != nil {
		return nil, err
	}

	tailCallMap, err := cebpf.NewMap(spec.Maps[memcacheMapMemcacheTrampoline])
	if err != nil {
		return nil, err
	}
	// The collection works on its own clone of the map.
	defer tailCallMap.Close()

	if err := ref.InsertInto(tailCallMap, 0); err != nil {
		return nil, err
	}

	return cebpf.NewCollectionWithOptions(spec, cebpf.CollectionOptions{
		MapReplacements: map[string]*cebpf.Map{
			memcacheMapMemcacheValue:      ref.CtxMap,
			memcacheMapMemcacheTrampoline: tailCallMap,
		},
	})
}

func (ep *eventProbe) close() error {
	var errs []error
	for _, ev := range ep.events {
		errs = append(errs, ev.Disable(), ev.Close())
	}
	ep.events = nil

	if ep.cleanup != nil {
		errs = append(errs, ep.cleanup())
		ep.cleanup = nil
	}

	return errors.Join(errs...)
}

func (mc *memcacheProbe) Unload() error {
	var errs []error
	for _, ep := range mc.probes {
		errs = append(errs, ep.close())
	}
	mc.probes = nil

	return errors.Join(errs...)
}
