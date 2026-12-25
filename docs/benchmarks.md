# Benchmarks

`hsbx bench` times real sandboxes on a live `home-sandboxd`, through the same HTTP API every client uses. It ships
with the CLI, so anyone can repeat a number on their own host.

## What is measured, and why

| Rule | Reason |
|---|---|
| Every create is a cold kernel boot (`boot_mode: "cold_kernel_boot"`) | a Linux kernel boots from an EROFS base and a fresh ext4 disk; nothing is restored from a memory snapshot or claimed from a pool of idle VMs, which are different operations with different numbers |
| First-command latency is always reported | a VM is useful once a command has run in it and exited 0, not when an API call returns or a state says `running` |
| Per-VM p95 and p99, with the sample count | an average hides the slow boots |
| Burst throughput and per-VM latency are separate fields | 8 VMs in 2 s is 4 VMs/s; it is not "250 ms per VM" |
| Refused creates are counted | a host that refuses half a burst did not serve it |
| Density reports the last quartile's launch rate | a host near saturation slows down at the end of the ramp, where an overall rate hides it |

## Run it

The defaults (2 vCPU, 2048 MiB, 16 GiB) fit most hosts. Run on an otherwise idle host: other sandboxes and other load
change every number here, `MemAvailable` most of all.

**It can cost stopped sandboxes their disk.** A live disk counts at its full `--disk` size, so `--density-count 32` at
the default 16 GiB claims 512 GiB. When a create does not fit the pool's disk budget, the daemon evicts the least
recently used stopped ephemeral sandboxes to make room, whoever they belong to, and their next resume is
`409 snapshot_expired`. Any suite can cause it; `burst` and `density` are the likely ones. Persistent sandboxes are
never evicted. On a host with stopped sandboxes worth keeping, make them persistent first
(`hsbx persist <ID>`) or pass a smaller `--disk`.

```sh
# Lifecycle: 50 sandboxes, one after another
hsbx bench --suite lifecycle --iterations 50 --out lifecycle.json

# Burst: 16 creates at the same moment
hsbx bench --suite burst --concurrency 16 --out burst.json

# Density, idle guests
hsbx bench --suite density --density-count 32 --out density-idle.json

# Density, active guests: each holds 512 MiB in /dev/shm while memory is measured
hsbx bench --suite density --density-count 32 --out density-active.json \
  --active-cmd 'dd if=/dev/urandom of=/dev/shm/fill bs=1M count=512'

# All three
hsbx bench --suite all --json > all.json
```

| Option | Default | |
|---|---|---|
| `--suite` | `lifecycle` | `lifecycle`, `burst`, `density` or `all` |
| `--base` | `base` | an EROFS base; without it: `base`, else `generic`, else `dev`, else the daemon's first base. A warm base is refused: it boots from a restored disk, not a fresh one |
| `--vcpu`, `--mem`, `--disk` | 2, 2048 MiB, 16 GiB | size of every sandbox |
| `--iterations` | 10 | lifecycle, 1 to 200 |
| `--concurrency` | 8 | burst, 1 to 128 |
| `--density-count` | 10 | density, 1 to 256 |
| `--active-cmd` | none | density: `sh -c` command run in every VM before memory is measured (at most 300 s) |
| `--out` | none | write the JSON report to this file |
| `--keep-on-error` | off | when the run fails, keep its sandboxes to look at |
| `--json` | off | print the same JSON report on stdout |

## Suites

Times are wall-clock milliseconds seen by the client, network round trips included: run `hsbx` on the host itself to
leave the network out. State changes are polled every 25 ms (`poll_interval_ms`), so `ready_ms`, `resume_ready_ms` and
the first-command times built on them can read up to one poll interval plus a round trip high.

### `lifecycle`

One sandbox at a time, destroyed before the next is created.

| Metric | From | To |
|---|---|---|
| `create_api_ms` | sending the create | its answer (admitted, not booted) |
| `ready_ms` | sending the create | state `running` |
| `first_command_ms` | sending the create | the first `true` exits 0 (includes `ready_ms`) |
| `exec_only_ms` | sending an exec | a second `true` exits 0, in the now running VM |
| `stop_ms` | sending the stop | state `stopped` (clean guest shutdown) |
| `resume_ready_ms` | sending the resume | state `running`: a kernel boot again, on the kept disk |
| `resume_first_command_ms` | sending the resume | the first `true` exits 0 |
| `destroy_ms` | sending the destroy | its answer |

A guest that does not power off in time is killed: that row has `clean_stop: false`, its resume includes a disk check,
and `unclean_stops` counts such rows. The suite ends at the first error.

### `burst`

`--concurrency` threads wait at a barrier and send their creates together. Each VM has its own `create_api_ms`,
`ready_ms` and `first_command_ms`.

| Field | Meaning |
|---|---|
| `batch_wall_ms` | first create sent to last VM finished (usable, refused or failed) |
| `effective_vms_per_sec` | VMs that ran their first command, divided by `batch_wall_ms` |
| `refused_503` | creates the daemon refused, mostly admission control (`capacity_exhausted`) |
| `errors`, `failures_by_code` | everything else that failed; every failure by its code, refusals included |

### `density`

Sandboxes are launched one after another, each running its first command before the next launch, and all stay up. The
ramp ends early at the first refusal or error (`ramp_ended`: `complete`, `refused` or `failed`).

| Field | Meaning |
|---|---|
| `live` | VMs up when memory was measured: each one's state is read again right after `mem_avail_after_mib` |
| `guest_mode` | `idle`, or `active` with `--active-cmd` |
| `vms_per_sec` | usable VMs per second over the whole ramp, those lost later included |
| `first_quartile_vms_per_sec`, `last_quartile_vms_per_sec` | the same over the first and last quarter of the VMs (rounded up); a much lower last quartile means the host was saturating |
| `mem_avail_before_mib`, `mem_avail_after_mib` | the host's `MemAvailable` from `/v1/health`, read 2 s (`settle_ms`) after the previous step |
| `running_before`, `running_after` | the daemon's active VMs then (`active_vms`), others' included |
| `delta_mem_avail_mib`, `avg_mem_per_vm_mib` | the drop in `MemAvailable`, and that divided by `live` |
| `vmm_memory` | RSS and PSS of this run's Firecracker processes, when `hsbx` runs on the host and can see them (PSS needs root); else null |

A VM that booted but is no longer `running` by then is an error, `vm_lost`: it is not in `live`, and the run fails. The
usual cause is a host out of memory, whose kernel kills VMMs.

Idle density is a best case: guest memory is only backed by the host once it is touched, so an idle 2 GiB VM costs far
less than 2 GiB. Never quote it as the number of working VMs a host holds; measure that with an `--active-cmd` that
looks like your workload.

`MemAvailable` is read after the command has exited, so the command must leave its memory in use: files in `/dev/shm`,
as above, or a process that stays. Memory that a finished process freed goes back to the host. A process that stays needs
its own session and no hold on the command's output, or it ends with the command:

```sh
hsbx bench --suite density --active-cmd 'setsid my-server >/dev/null 2>&1 & sleep 10'
```

## Statistics

Each metric has `n`, `min`, `p50`, `p95`, `p99`, `max` and `mean` over the sandboxes that got that far. Quantiles are
nearest-rank (`quantile_method: "nearest_rank"`): `p` is the sample at rank `ceil(p / 100 × n)` of the sorted samples,
so every quantile is a time that was really measured. With few samples the tail is the maximum: p95 needs at least 20
samples, and p99 at least 100, to be anything else. Quote `n` with them.

## Report

`--json` and `--out` give the same document:

| Field | Content |
|---|---|
| `schema_version` | `1` |
| `tool_version`, `daemon_version` | versions of `hsbx` and `home-sandboxd` |
| `ok`, `failure` | whether the run succeeded; else the first failure's `code`, `message` and HTTP `status` |
| `run_id`, `started_at` | the run's label value; Unix seconds |
| `boot_mode`, `quantile_method` | `cold_kernel_boot`, `nearest_rank` |
| `server_url` | the daemon's `http://host:port` |
| `config` | the options used, `poll_interval_ms`, `settle_ms`; `active_cmd_set` says whether there was a command, never which |
| `host.before`, `host.after` | `/v1/health` before the first sandbox and after cleanup |
| `suites.<name>` | the suite's fields, `attempted`, `succeeded`, `refused_503`, `errors`, `failures_by_code`, `summary` (`{metric: {n, min, p50, ...}}`, null when nothing got that far) and `raw` (one row per sandbox) |
| `cleanup` | ids `kept` by `--keep-on-error`, and any `leftover` that could not be destroyed |

The API token is never in it. `server_url`, `host` and error messages describe your host: read a report before you
publish it.

Exit codes: 0 when the run succeeded, refusals included; 1 for a failed run (or when every create was refused); 2 for a
usage error; 3 when the daemon is unreachable; 4 for a conflict; 128 + n when stopped by signal n. A failed run still
prints its report; an interrupted one does not, even when the signal comes during the final cleanup.

## Cleanup

Every sandbox carries the label `hsbx_bench=<run_id>`. Whether the run succeeds, fails or is interrupted (SIGINT,
SIGTERM, SIGHUP), `hsbx bench` destroys the sandboxes it created and any other with its label, and destroys no others.
Its creates can still make the daemon evict stopped ephemeral sandboxes ([Run it](#run-it)). With `--keep-on-error` a
failed run destroys nothing and lists what it kept; an interrupted one still cleans up. A second signal during the
cleanup ends `hsbx` at once. Under `nohup`, SIGHUP stays ignored.

If `hsbx` is killed outright, the sandboxes' TTL (10 minutes; longer for `density`) stops them, and the daemon later
removes them as it does any stopped ephemeral sandbox. To find and remove them now:

```sh
hsbx ls --label hsbx_bench=<run_id>
hsbx destroy <ID>
```
