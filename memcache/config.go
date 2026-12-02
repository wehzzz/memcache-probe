package memcache

import (
	"errors"
	"fmt"
	"strings"
)

// Perf cache config component types matching <linux/perf_event.h>.
type (
	perfHWCacheID     uint64
	perfHWCacheOp     uint64
	perfHWCacheResult uint64
)

// Constants matching <linux/perf_event.h>
const (
	// Perf event types
	perfTypeHardware uint32 = 0 // PERF_TYPE_HARDWARE
	perfTypeHWCache  uint32 = 3 // PERF_TYPE_HW_CACHE

	// Hardware event IDs (PERF_TYPE_HARDWARE)
	perfHWCPUCycles    uint64 = 0 // PERF_COUNT_HW_CPU_CYCLES
	perfHWInstructions uint64 = 1 // PERF_COUNT_HW_INSTRUCTIONS
	perfHWCacheMisses  uint64 = 3 // PERF_COUNT_HW_CACHE_MISSES
	perfHWBranchMisses uint64 = 5 // PERF_COUNT_HW_BRANCH_MISSES

	// Cache IDs (PERF_TYPE_HW_CACHE)
	perfHWCacheL1D  perfHWCacheID = 0 // L1 Data
	perfHWCacheL1I  perfHWCacheID = 1 // L1 Instruction
	perfHWCacheLLC  perfHWCacheID = 2 // Last Level Cache (L3)
	perfHWCacheDTLB perfHWCacheID = 3 // Data TLB
	perfHWCacheITLB perfHWCacheID = 4 // Instruction TLB

	// Cache Operations
	perfHWCacheOpRead  perfHWCacheOp = 0
	perfHWCacheOpWrite perfHWCacheOp = 1

	// Cache Results
	perfHWCacheResultAccess perfHWCacheResult = 0 // Total references/accesses
	perfHWCacheResultMiss   perfHWCacheResult = 1 // Misses
)

// defaultFreq is the sample frequency in Hz used if neither count nor freq is set.
// 11 Hz is prime to avoid lockstep aliasing with 10/50/100/1000 Hz timers while
// keeping 5-event overhead bounded (55 samples/s/core).
const defaultFreq uint64 = 11

// maxCount is the largest accepted sample period. Sample values are reported
// as int64, and the period of a sample is scaled up for the time the event
// was multiplexed off the PMU. The limit leaves 15 bits of headroom for that.
const maxCount = 1 << 48

// Supported events, named as in `perf list`.
var supportedEvents = []perfEventSpec{
	{"L1-dcache-loads", perfTypeHWCache, makeCacheConfig(perfHWCacheL1D, perfHWCacheOpRead, perfHWCacheResultAccess)},
	{"L1-dcache-load-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheL1D, perfHWCacheOpRead, perfHWCacheResultMiss)},
	{"L1-dcache-stores", perfTypeHWCache, makeCacheConfig(perfHWCacheL1D, perfHWCacheOpWrite, perfHWCacheResultAccess)},
	{"L1-dcache-store-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheL1D, perfHWCacheOpWrite, perfHWCacheResultMiss)},
	{"L1-icache-load-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheL1I, perfHWCacheOpRead, perfHWCacheResultMiss)},
	{"LLC-loads", perfTypeHWCache, makeCacheConfig(perfHWCacheLLC, perfHWCacheOpRead, perfHWCacheResultAccess)},
	{"LLC-load-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheLLC, perfHWCacheOpRead, perfHWCacheResultMiss)},
	{"LLC-stores", perfTypeHWCache, makeCacheConfig(perfHWCacheLLC, perfHWCacheOpWrite, perfHWCacheResultAccess)},
	{"LLC-store-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheLLC, perfHWCacheOpWrite, perfHWCacheResultMiss)},
	{"dTLB-load-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheDTLB, perfHWCacheOpRead, perfHWCacheResultMiss)},
	{"iTLB-load-misses", perfTypeHWCache, makeCacheConfig(perfHWCacheITLB, perfHWCacheOpRead, perfHWCacheResultMiss)},
	{"branch-misses", perfTypeHardware, perfHWBranchMisses},
	{"cache-misses", perfTypeHardware, perfHWCacheMisses},
	{"cpu-cycles", perfTypeHardware, perfHWCPUCycles},
	{"instructions", perfTypeHardware, perfHWInstructions},
}

func lookupEvent(name string) (perfEventSpec, bool) {
	for _, ev := range supportedEvents {
		if strings.EqualFold(ev.name, name) {
			return ev, true
		}
	}
	return perfEventSpec{}, false
}

// Config holds the YAML configuration for the memcache probe. The options
// follow the long options of `perf record`.
//
//	extensions:
//	  memcache:
//	    event: [LLC-load-misses, L1-dcache-load-misses, L1-icache-load-misses, dTLB-load-misses, branch-misses]
//	    freq: 11                        # perf record -F (default)
//	    # count: 1048576                # perf record -c, instead of freq
type Config struct {
	Event []string `mapstructure:"event"`
	Count uint64   `mapstructure:"count"`
	Freq  uint64   `mapstructure:"freq"`
}

func createDefaultConfig() *Config {
	return &Config{
		Event: []string{
			"LLC-load-misses",
			"L1-dcache-load-misses",
			"L1-icache-load-misses",
			"dTLB-load-misses",
			"branch-misses",
		},
	}
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	var errs []error
	if len(c.Event) == 0 {
		errs = append(errs, fmt.Errorf("memcache: event must list at least one of %v", validEvents()))
	}
	seen := make(map[string]struct{}, len(c.Event))
	for _, ev := range c.Event {
		found, ok := lookupEvent(ev)
		if !ok {
			errs = append(errs, fmt.Errorf("memcache: invalid event %q, must be one of %v", ev, validEvents()))
			continue
		}
		name := found.name
		if _, dup := seen[name]; dup {
			errs = append(errs, fmt.Errorf("memcache: event %q is listed more than once", ev))
		}
		seen[name] = struct{}{}
	}
	if c.Count > maxCount {
		errs = append(errs, fmt.Errorf("memcache: count %d exceeds the maximum of %d", c.Count, uint64(maxCount)))
	}
	if c.Count != 0 && c.Freq != 0 {
		errs = append(errs, errors.New("memcache: count and freq can not be used together"))
	}
	return errors.Join(errs...)
}

type perfEventSpec struct {
	name      string
	eventType uint32
	config    uint64
}

func (c *Config) events() []perfEventSpec {
	events := make([]perfEventSpec, 0, len(c.Event))
	for _, ev := range c.Event {
		if found, ok := lookupEvent(ev); ok {
			events = append(events, found)
		}
	}
	return events
}

func (c *Config) sampling() (value uint64, freq bool) {
	switch {
	case c.Freq != 0:
		return c.Freq, true
	case c.Count != 0:
		return c.Count, false
	default:
		return defaultFreq, true
	}
}

func makeCacheConfig(cache perfHWCacheID, op perfHWCacheOp, result perfHWCacheResult) uint64 {
	return uint64(cache) | (uint64(op) << 8) | (uint64(result) << 16)
}

func validEvents() []string {
	names := make([]string, 0, len(supportedEvents))
	for _, ev := range supportedEvents {
		names = append(names, ev.name)
	}
	return names
}
