# memcache-probe

An OpenTelemetry Collector extension that plugs into the
[OpenTelemetry eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
and records stack traces where hardware cache events occur, such as L1 data
cache or last level cache loads, stores and their misses. It opens a perf event
for each configured cache event on every online CPU and triggers the profiler's
stack unwinder whenever the counter overflows.

Status: development. Linux on amd64 and arm64 only.

## Build

Requires Go and clang.

```sh
make otelcol-memcache-profiler
```

The collector binary is written to `dist/otelcol-memcache-probe`.

## Configuration

Enable the extension and reference it from the `profiling` receiver:

```yaml
extensions:
  memcache:
    event:
      - LLC-load-misses
      - L1-dcache-load-misses
      - L1-icache-load-misses
      - dTLB-load-misses
      - branch-misses
    freq: 11  # like perf record -F (default)

receivers:
  profiling:
    probes:
      - memcache

exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:4317
    tls:
      insecure: true

service:
  extensions: [memcache]
  pipelines:
    profiles:
      receivers: [profiling]
      exporters: [otlp_grpc]
```

The options follow `perf record`:

| Option  | perf | Description |
|---------|------|-------------|
| `event` | `-e` | One or more of `LLC-load-misses`, `L1-dcache-load-misses`, `L1-icache-load-misses`, `dTLB-load-misses`, `branch-misses` (default 5), plus opt-in `L1-dcache-loads`, `L1-dcache-stores`, `L1-dcache-store-misses`, `LLC-loads`, `LLC-stores`, `LLC-store-misses`, `iTLB-load-misses`, `cache-misses`, `cpu-cycles`, `instructions` (`cpu-cycles` and `instructions` are off by default). Each event is exported as its own profile. |
| `freq`  | `-F` | Sample at this frequency in Hz. Defaults to `11` Hz when neither `freq` nor `count` is set. Can not be combined with `count`. |
| `count` | `-c` | Sample every N events, at most 2^48. Can not be combined with `freq`. |

The values shown above are the defaults. Only user space is sampled, as with
the `:u` event modifier. If `LLC-load-misses` returns `ENOENT` or `EOPNOTSUPP`,
the probe falls back to `cache-misses` (unless already configured). Events that
return `ENOENT`, `EOPNOTSUPP`, or `EACCES` from `perf_event_open` are logged as
warnings and skipped; if no events can be opened, the probe becomes a no-op.

## Run

```sh
sudo ./dist/otelcol-memcache-probe \
  --config=config/config.yaml \
  --feature-gates=+service.profilesSupport
```

The host must expose hardware cache events, which is often not the case
inside virtual machines.

## License

Apache-2.0. The eBPF code in `bpf/` is GPL-2.0.
