package memcache

import (
	"slices"
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	tests := map[string]struct {
		cfg     Config
		wantErr bool
	}{
		"default":         {cfg: *createDefaultConfig()},
		"several events":  {cfg: Config{Event: []string{"LLC-loads", "LLC-load-misses", "L1-dcache-store-misses", "branch-misses"}}},
		"hw opt-in":       {cfg: Config{Event: []string{"cache-misses", "cpu-cycles", "instructions", "iTLB-load-misses"}}},
		"lower case":      {cfg: Config{Event: []string{"llc-stores", "dtlb-load-misses"}}},
		"count":           {cfg: Config{Event: []string{"LLC-load-misses"}, Count: 10000}},
		"freq":            {cfg: Config{Event: []string{"LLC-load-misses"}, Freq: 99}},
		"max count":       {cfg: Config{Event: []string{"LLC-load-misses"}, Count: maxCount}},
		"count too large": {cfg: Config{Event: []string{"LLC-load-misses"}, Count: maxCount + 1}, wantErr: true},
		"count overflow":  {cfg: Config{Event: []string{"LLC-load-misses"}, Count: 1 << 63}, wantErr: true},
		"no event":        {cfg: Config{}, wantErr: true},
		"unknown event":   {cfg: Config{Event: []string{"L2-dcache-load-misses"}}, wantErr: true},
		"other hw event":  {cfg: Config{Event: []string{"cycles"}}, wantErr: true},
		"duplicate event": {cfg: Config{Event: []string{"LLC-loads", "llc-loads"}}, wantErr: true},
		"count and freq":  {cfg: Config{Event: []string{"LLC-loads"}, Count: 1000, Freq: 99}, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := createDefaultConfig()
	want := []string{
		"LLC-load-misses",
		"L1-dcache-load-misses",
		"L1-icache-load-misses",
		"dTLB-load-misses",
		"branch-misses",
	}
	if !slices.Equal(cfg.Event, want) {
		t.Fatalf("default events = %v, want %v", cfg.Event, want)
	}
	if slices.Contains(cfg.Event, "cpu-cycles") || slices.Contains(cfg.Event, "instructions") {
		t.Fatalf("cpu-cycles and instructions must be OFF by default: %v", cfg.Event)
	}
}

func TestEvents(t *testing.T) {
	names := []string{
		"L1-dcache-loads", "L1-dcache-load-misses", "L1-dcache-stores", "L1-dcache-store-misses",
		"L1-icache-load-misses",
		"LLC-loads", "LLC-load-misses", "LLC-stores", "LLC-store-misses",
		"dTLB-load-misses", "iTLB-load-misses",
		"branch-misses", "cache-misses", "cpu-cycles", "instructions",
	}

	var cfg Config
	for _, name := range names {
		cfg.Event = append(cfg.Event, strings.ToLower(name))
	}
	wantTypes := []uint32{
		perfTypeHWCache, perfTypeHWCache, perfTypeHWCache, perfTypeHWCache,
		perfTypeHWCache,
		perfTypeHWCache, perfTypeHWCache, perfTypeHWCache, perfTypeHWCache,
		perfTypeHWCache, perfTypeHWCache,
		perfTypeHardware, perfTypeHardware, perfTypeHardware, perfTypeHardware,
	}
	wantConfigs := []uint64{
		0x0, 0x10000, 0x100, 0x10100,
		0x10001,
		0x2, 0x10002, 0x102, 0x10102,
		0x10003, 0x10004,
		0x5, 0x3, 0x0, 0x1,
	}

	var gotTypes []uint32
	var gotConfigs []uint64
	var gotNames []string
	for _, ev := range cfg.events() {
		gotTypes = append(gotTypes, ev.eventType)
		gotConfigs = append(gotConfigs, ev.config)
		gotNames = append(gotNames, ev.name)
	}
	if !slices.Equal(gotNames, names) {
		t.Fatalf("events() names = %v, want %v", gotNames, names)
	}
	if !slices.Equal(gotTypes, wantTypes) {
		t.Fatalf("events() types = %v, want %v", gotTypes, wantTypes)
	}
	if !slices.Equal(gotConfigs, wantConfigs) {
		t.Fatalf("events() configs = %#x, want %#x", gotConfigs, wantConfigs)
	}
}

func TestSampling(t *testing.T) {
	tests := map[string]struct {
		cfg       Config
		wantValue uint64
		wantFreq  bool
	}{
		"default": {cfg: Config{}, wantValue: defaultFreq, wantFreq: true},
		"count":   {cfg: Config{Count: 5000}, wantValue: 5000},
		"freq":    {cfg: Config{Freq: 99}, wantValue: 99, wantFreq: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			value, freq := tc.cfg.sampling()
			if value != tc.wantValue || freq != tc.wantFreq {
				t.Fatalf("sampling() = %d, %t, want %d, %t", value, freq, tc.wantValue, tc.wantFreq)
			}
		})
	}
}
