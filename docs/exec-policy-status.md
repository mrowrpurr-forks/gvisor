# Synchronous exec-policy: implementation status

Base commit: `3eae2d1608491f671e75f0f8ae4bf39a563c5ddb`
(`docs/exec-policy-base-commit.txt`).

This is an honest accounting of what is implemented and how it was verified, and
what is not yet done. "Unit" = bazel test in the gVisor build container.
"Live" = real `runsc do` sandbox with the donated-socket daemon.

## What runs and how it was verified

### Live end-to-end (`runsc do`, forked runsc + example daemon)

`examples/execpolicy/test/run-demo.sh`, run in a privileged Linux container,
passes all three cases:

1. **Container-start gate** — initial process
   `sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'` is denied
   before it runs: daemon returns DENY/EACCES, runsc reports
   `starting sandbox: permission denied` (exit 128), and neither `BEFORE` nor
   `AFTER` is printed.
2. **Guest execve gate** — an initial shell whose argv does not literally contain
   the marker (assembled at runtime) is allowed to start, then execs
   `/bin/echo EXECVE_RAN:AGENTEXEC_TEST_DENY`. That execve fires `sentry/execve`,
   the daemon returns DENY, the exec is aborted (`exec: /bin/echo: Permission
   denied`, exit 126), and `EXECVE_RAN` is never printed. The request carried the
   complete Sentry-copied argv `["/bin/echo","EXECVE_RAN:AGENTEXEC_TEST_DENY"]`.
3. **Allow** — `sh -c 'echo ALLOWED'` returns ALLOW and prints `ALLOWED` (exit 0).

This exercises the full path: `runsc` connects to the daemon outside the sandbox,
donates the fd, the Sentry sends a sanitized request, blocks, and applies the
verdict; both the `execve` and `container/start` points enforce.

### Security breakout suite (live, `runsc do`)

`examples/execpolicy/test/run-breakout.sh` attempts to smuggle a
marker-bearing exec past the sink through every exec vector, then verifies each
was denied. Interception is at `Task.Execve` on the Sentry-copied argv — the
single chokepoint for all exec routes — so naming, path indirection, fd-based
exec, and in-memory executables cannot bypass it.

Result: **15/15 attempts denied, all as `kind:execve` carrying the marker in the
copied argv; none bypassed.** A benign marker-free exec still runs, and the
harness process survives 9 consecutive denials and continues — demonstrating a
denied exec leaves the original process usable.

Vectors covered (syscall-level C harness + shell-level tricks):

| vector | result |
|--------|--------|
| `execve` | denied |
| `execveat(AT_FDCWD)` | denied |
| `execveat(fd, "", AT_EMPTY_PATH)` | denied |
| `fexecve` (open fd) | denied |
| `execvp` (PATH search) | denied |
| `posix_spawn` | denied |
| `memfd_create` + `fexecve` (anonymous in-memory exec) | denied |
| shebang script (`#!/bin/sh`) | denied (script exec itself intercepted) |
| `argv[0]` spoof (benign name) | denied |
| renamed shell interpreter | denied |
| symlinked binary | denied |
| copied/renamed binary | denied |
| `/proc/self/fd/...` path indirection | denied |
| PATH-resolved bare name | denied |

This is the concrete evidence for acceptance criteria 7, 8, 9, and 10.

### Milestones

| Milestone | Status | Verification |
|-----------|--------|--------------|
| M0 repository orientation | done | `docs/current-exec-flow.md`, `docs/seccheck-flow.md`, base commit pinned; hook placement confirmed from source |
| M1 hardcoded in-process denial | done | unit (`execpolicy_test.go`) + live |
| M2 external synchronous protocol | done | unit (`wire`, sink protocol path, `server`) + live |
| M3 container-start approval | done | unit + live (initial process gated in `runsc/boot/loader.go`) |
| M4 deterministic policy engine | done | unit (`examples/execpolicy/policy`) |
| M5 shell source extraction | done | unit (`sh -c`, `-lc`, `-xec`, `--command`, busybox, renamed shells, positional params) |
| M6 tree-sitter | **partial** | a lightweight command splitter stands in; see below |
| M7 human approval | **partial** | the sink blocks for the full timeout and applies late verdicts (timeout tested); the example daemon is deterministic, no human UI |
| M8 script / interpreter chains | **partial** | interpreter `-c/-e` extraction done; shebang-script content capture not done |
| M9 filesystem-event integration | not started | intentionally deferred until exec denial is stable |

### Failure modes and concurrency

- **enforce / audit / disabled** — implemented and unit-tested (timeout,
  disconnect, malformed/oversized response, disallowed errno, unknown decision,
  wrong request id → deny under enforce, allow under audit).
- **Serialized concurrency (MVP)** — implemented and unit-tested (50 concurrent
  execs serialize correctly, ids correlate). The multiplexed design (reader
  goroutine + pending map) is **not** implemented; the serialized model is
  documented as blocking later execs in the same sandbox during one approval.
- **Stop semantics** — `Stop()` closes the endpoint, marks closed, and makes new
  requests fail fast (unit-tested).

### Security posture

- **Env redaction** — the sink builds a sanitized request from an explicit field
  allowlist; env is omitted unless `include_env: true` (unit-tested). The wire
  protocol is self-contained (does not import the point schemas), so point fields
  cannot leak by accident.
- **Bounded messages** — hard max on every read; oversized datagrams are rejected,
  not parsed (unit-tested).
- **errno allowlist** — only EACCES/EPERM/ETIMEDOUT accepted from the daemon;
  anything else is a protocol error handled per fail-mode.

## Acceptance criteria (kickoff §22)

| # | Criterion | Status |
|---|-----------|--------|
| 1 | Every guest `execve()` reaches the sink | done (hook at `task_exec.go` execve point) |
| 2 | Every guest `execveat()` reaches the same sink | done (shared internal path) — not separately live-tested |
| 3 | Sink receives copied, stable argv | done (live: full argv observed) |
| 4 | Shell `-c` source arrives as one argument | done (live + unit) |
| 5 | Denying `sh -c 'a && b && c'` prevents `a` | done (live, container-start) |
| 6 | Denying `bash -c 'a && b && c'` prevents `a` | done by construction; live-tested with sh, not bash |
| 7 | Renaming a shell does not bypass | done (unit: renamed shell still extracted/denied) |
| 8 | Direct native binary exec intercepted | done (live: `/bin/echo` execve denied) |
| 9 | `argv[0]` spoofing does not bypass | done (live breakout suite: spoofed argv[0] denied) |
| 10 | `execveat(AT_EMPTY_PATH)` covered | done (live breakout suite: `execveat(fd,"",AT_EMPTY_PATH)` denied) |
| 11 | Node `exec()` covered | not tested (needs node in a rootfs) |
| 12 | Node `{shell:true}` covered | not tested |
| 13 | Bun native spawn covered | not tested |
| 14 | Initial container process approval | done (live, container-start gate) |
| 15 | `docker exec`-style creation | subcontainer gate wired; not live-tested with docker |
| 16 | Policy-server failure obeys fail mode | done (unit) |
| 17 | Denied exec returns predictable errno | done (live: EACCES → 126/128) |
| 18 | Denied exec leaves original process usable | done by hook placement (see `docs/current-exec-flow.md`); no leak/multithread test yet |
| 19 | Concurrent requests can't consume each other's responses | done (unit, serialized) |
| 20 | No request includes env by default | done (unit) |
| 21 | Unit/build tests run from Docker on this host | done (Windows + Docker Desktop) |
| 22 | ≥1 direct integration harness runs from Docker without touching outer daemon | done (`docker/build-env.Dockerfile` + privileged `runsc do`) |

## Known gaps / next steps

- **Tree-sitter (M6):** `examples/execpolicy/policy.Commands` is a conservative
  operator-split, not a real parse. It is the documented seam for a tree-sitter
  parser; quotes, subshells, and command substitution are not fully handled.
- **Human approval (M7):** the transport already blocks for the whole timeout, so
  a human-approval daemon is a daemon-side change only; no UI is shipped.
- **Kernel/task hardening tests (kickoff §12):** the hook placement is documented
  and argued from source, but the leak/multithread/`PTRACE_EVENT_EXEC` tests
  around `Task.Execve` are not yet written.
- **Multiplexed concurrency:** serialized MVP only.
- **Runtime coverage (Node/Bun/native APIs), shebang capture, performance
  measurements:** not done.

## How to reproduce

```bash
# Unit tests (any host with Docker):
docker build -f docker/build-env.Dockerfile -t gvisor-execpolicy-env .
docker run --rm -v gvisor-bazel-cache:/root/.cache/bazel gvisor-execpolicy-env \
  bazel test //pkg/sentry/seccheck/sinks/execpolicy/... //examples/execpolicy/...

# Live demo (privileged Linux container):
docker run --privileged --rm -v gvisor-bazel-cache:/root/.cache/bazel \
  gvisor-execpolicy-env bash -c \
  "bazel build //runsc:runsc //examples/execpolicy:execpolicy && \
   bash examples/execpolicy/test/in-container-demo.sh"

# Security breakout suite (privileged Linux container):
docker run --privileged --rm -v gvisor-bazel-cache:/root/.cache/bazel \
  gvisor-execpolicy-env bash -c \
  "bazel build //runsc:runsc //examples/execpolicy:execpolicy && \
   bash examples/execpolicy/test/in-container-breakout.sh"
```

## Test inventory (what exists and where)

| Test | File | Kind | What it checks |
|------|------|------|----------------|
| sink unit tests | `pkg/sentry/seccheck/sinks/execpolicy/execpolicy_test.go` | unit | in-process marker deny/allow, ContainerStart, registration, disabled mode, env redaction, request-id uniqueness, protocol allow/deny (EACCES/EPERM/ETIMEDOUT), invalid-response enforce-deny, audit fail-open, timeout, disconnect, Stop fail-fast, 50-way concurrency |
| wire unit tests | `pkg/sentry/seccheck/sinks/execpolicy/wire/wire_test.go` | unit | datagram round-trip, oversize write/read rejection, peer-close detection |
| server unit tests | `pkg/sentry/seccheck/sinks/execpolicy/server/server_test.go` | unit | daemon allow/deny, request-id correlation, clean shutdown |
| policy unit tests | `examples/execpolicy/policy/{policy,shellparse}_test.go` | unit | shell `-c` extraction (all flag shapes, busybox, renamed, positional params), interpreter `-c`, command splitting, engine allow/deny incl. denylist and git subcommands |
| live demo | `examples/execpolicy/test/run-demo.sh` (+ `in-container-demo.sh`) | live `runsc do` | container-start gate, guest-execve gate, allow path |
| security breakout | `examples/execpolicy/test/{breakout.c,run-breakout.sh}` (+ `in-container-breakout.sh`) | live `runsc do` | 14 bypass vectors all denied; benign exec works; process survives repeated denials |

All unit tests run in the gVisor build container via `bazel test`; `nogo`
static-analysis targets are built alongside and also pass. Live tests require a
privileged Linux container so `runsc` can create sandboxes.
