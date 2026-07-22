# Fork changes & regression guard

This fork adds **synchronous exec approval** (the `execpolicy` sink). This
document is the handoff for anyone adding features to this fork — especially the
planned filesystem-hook system, which will touch the same areas (the seccheck
framework and `runsc/boot`). Read the "Invariants that must not regress" section
before changing anything under `runsc/boot` or `pkg/sentry/seccheck`.

Base commit: `3eae2d1608491f671e75f0f8ae4bf39a563c5ddb`
(`docs/exec-policy-base-commit.txt`).

## Every real gVisor file changed

Only **three** existing files are modified; everything else is new, isolated
code. Diffs are small and deliberate.

| File | Change | Why | Regression risk |
|------|--------|-----|-----------------|
| `runsc/boot/loader.go` | Two `ContainerStart` seccheck callsites changed from `_ = SentToSinks(...)` (error discarded) to `if err := SentToSinks(...); err != nil { return err }`. In `run()` (root container) and `startSubcontainer()`. | Gate the **initial** container process. The seccheck fires *after* `createContainerProcess` but *before* `l.k.Start()` / `l.k.StartProcess()`, so returning the error aborts the run before the app threads execute. Without this, a denied initial `sh -c ...` still runs. | **HIGH.** No unit test covers this (needs a running loader). Only the live scripts catch a regression. If you rework container startup, preserve both gates and keep them before `k.Start()`/`k.StartProcess()`. |
| `runsc/boot/seccheck.go` | Added blank import `_ ".../sinks/execpolicy"`. | Registers the sink so `--pod-init-config` can select it. | Low. Removing it silently disables the sink. |
| `runsc/boot/BUILD` | Added `//pkg/sentry/seccheck/sinks/execpolicy` to `deps`. | Bazel needs the dep for the blank import. | Low. |

### Contract change to be aware of

Before this fork, `Sink.ContainerStart` errors were **discarded** in
`runsc/boot/loader.go`. Now they **abort container start**. The stock sinks
(`null`, `remote`) return nil from `ContainerStart`, so they are unaffected. But
**any new sink** (e.g. a filesystem-hook sink) that returns an error from
`ContainerStart` will now gate container startup. This is intended, but know it
before you reuse the framework.

The `Sink.Execve` error-aborts-exec behavior is upstream gVisor, not this fork —
see `docs/current-exec-flow.md` for the exact hook placement.

## New code added (isolated, low blast radius)

| Path | Purpose |
|------|---------|
| `pkg/sentry/seccheck/sinks/execpolicy/` | The sink: sanitized request, AF_UNIX SOCK_SEQPACKET protocol, enforce/audit/disabled modes, serialized transaction. Sub-packages `wire/` (framing), `server/` (daemon library), generated `protocol_go_proto`. |
| `examples/execpolicy/` | Example daemon (`main.go`), deterministic policy + shell extraction (`policy/`), `pod_init.json`, and the live test harnesses under `test/`. |
| `docs/` | `current-exec-flow.md`, `seccheck-flow.md`, `exec-policy-status.md` (full test inventory + acceptance criteria), `exec-policy-base-commit.txt`, this file. |
| `docker/` | `build-env.Dockerfile` (repeatable build), `execpolicy-test.Dockerfile`; `.dockerignore` at repo root. |

## Invariants that must not regress

Each of these is a promise the fork makes. The **Guard** column is how a
regression is caught. Note which are **not** covered by `bazel test`.

| Invariant | Guard |
|-----------|-------|
| A guest `execve`/`execveat` with the deny marker in argv is denied (EACCES) and the target never runs | `execpolicy_test.go` (unit, in-process) **+** `test/run-breakout.sh` (live) |
| No exec vector bypasses interception (execveat/AT_EMPTY_PATH, fexecve, memfd, execvp, posix_spawn, shebang, argv0 spoof, renamed/symlinked binaries, /proc/self/fd, PATH) | `test/run-breakout.sh` (live) — **NOT in `bazel test`** |
| Initial container process (`container/start`) denial gates startup | `test/run-demo.sh` (live) — **NOT in `bazel test`**; the `loader.go` gate is the mechanism |
| A denied exec leaves the original process usable | `test/run-breakout.sh` (harness survives 9 denials, then execs successfully) — **NOT in `bazel test`** |
| Protocol: oversized/malformed/wrong-id/disallowed-errno rejected; enforce denies, audit allows | `execpolicy_test.go`, `wire_test.go` (unit) |
| Env not forwarded unless `include_env: true` | `execpolicy_test.go` (unit) |
| Concurrent execs cannot consume each other's responses | `execpolicy_test.go` `TestConcurrentTransactionsSerialize` (unit) |

**The live scripts are the only guard for the three highest-value security
invariants.** Run them after any change to `runsc/boot`, the seccheck framework,
or the exec path. Consider wiring them into CI.

## How to run every test

No `make` / WSL required; everything runs through Docker.

```bash
# Build the reusable env image (fast COPY layer; re-run after editing source).
docker build -f docker/build-env.Dockerfile -t gvisor-execpolicy-env .

# 1. Unit tests + nogo static analysis (any host with Docker):
docker run --rm -v gvisor-bazel-cache:/root/.cache/bazel gvisor-execpolicy-env \
  bazel test //pkg/sentry/seccheck/sinks/execpolicy/... //examples/execpolicy/...

# 2. Build runsc with the sink registered:
docker run --rm -v gvisor-bazel-cache:/root/.cache/bazel gvisor-execpolicy-env \
  bazel build //runsc:runsc

# 3. Live functional demo (privileged; runsc creates a sandbox):
docker run --privileged --rm -v gvisor-bazel-cache:/root/.cache/bazel \
  gvisor-execpolicy-env bash -c \
  "bazel build //runsc:runsc //examples/execpolicy:execpolicy && \
   bash examples/execpolicy/test/in-container-demo.sh"

# 4. Live security breakout suite (privileged):
docker run --privileged --rm -v gvisor-bazel-cache:/root/.cache/bazel \
  gvisor-execpolicy-env bash -c \
  "bazel build //runsc:runsc //examples/execpolicy:execpolicy && \
   bash examples/execpolicy/test/in-container-breakout.sh"
```

Expected: step 1 → all targets pass; step 3 → `DEMO PASSED`; step 4 →
`ALL BREAKOUTS BLOCKED`.

## Build gotchas (learned the hard way)

- **No `make` on non-Linux hosts / no unix docker socket** — the stock
  `tools/bazel.mk` flow assumes a Linux host. Use `docker/build-env.Dockerfile`
  instead: it bakes a line-ending-normalized source tree and you run bazel in it
  with the `gvisor-bazel-cache` volume mounted.
- **CRLF** — a Windows checkout has CRLF; bazel's shell scripts fail
  (`workspace_status.sh: not found`, exit 127). The build-env Dockerfile runs
  `dos2unix` over the tree to fix this.
- **`.dockerignore`** — excludes `.git` and the `bazel-*` convenience symlinks.
  A bind-mounted bazel run leaves dangling `bazel-bin` etc. symlinks in the repo
  root that break `COPY`; do not commit them, and don't bind-mount the Windows
  tree for builds.
- **Generated proto label ≠ Go import path.** For `proto_library(name="protocol")`
  the bazel dep is `//path:protocol_go_proto` (colon, same package) but the Go
  import is `.../path/protocol_go_proto` (slash).
- **Never name a proto field `errno`.** It is a C macro; the auto-generated C++
  proto (`_cc_proto`, built by the macro even if unused) fails to compile. This
  fork uses `linux_errno`.
- **`checklocks`** — `nogo` runs it. Fields accessed under a mutex need a
  `// +checklocks:mu` annotation; fields set once at construction and never
  reassigned should NOT be annotated (see the `endpoint` field comment in
  `execpolicy.go`).

## Guidance for the filesystem-hook work

The exec-policy sink is a working template for "synchronous, optionally-blocking
observation on the guest path". For fs-hooks:

- Prefer adding new seccheck **points** (like `sentry/execve`) at the fs
  operation sites and a new **sink**, rather than a parallel mechanism. Sinks
  that only observe should return nil; sinks that block/deny return an error at a
  site where the caller propagates it (as the execve point does).
- Confirm, per fs operation, whether the callsite actually propagates a sink
  error (the way `Task.Execve` does) — many seccheck points are notification-only
  (like `container/start` was before this fork). Blocking requires the callsite
  to honor the error *before* the effect happens.
- Reuse the `execpolicy` transport shape (SOCK_SEQPACKET, sanitized request,
  fail-mode handling) rather than reinventing it.
- After any change, run all four steps above — the live scripts especially.
