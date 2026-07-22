# Project Kickoff: Synchronous Exec Approval in a gVisor Fork

## 1. Mission

Fork gVisor and add synchronous, externally controlled approval for guest process execution.

Every guest `execve()` and `execveat()` must produce an approval request containing:

* The resolved executable
* The complete copied argument vector
* Guest process and container identity
* Executable metadata
* Optional executable digest
* Enough information to recognize embedded shell programs such as `sh -c ...`

The execution must remain paused until the policy component responds with:

```text
ALLOW
```

or:

```text
DENY with errno
```

A denied execution must return an error to the guest process without installing or running the new executable image.

Primary acceptance case:

```bash
sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'
```

The policy engine must receive:

```text
binary: /bin/sh

argv:
  [0] sh
  [1] -c
  [2] echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER
```

When denied:

* `/bin/sh` must not begin running the supplied program.
* `BEFORE` must not appear.
* `AFTER` must not appear.
* The caller must receive `EACCES` or the configured denial errno.

The same behavior must apply to:

```bash
bash -c 'a && b && c'
bash -lc 'a && b && c'
dash -c 'a && b && c'
zsh -c 'a && b && c'
/tmp/downloaded-shell -c 'a && b && c'
```

The executable name and location must not determine whether interception occurs. Every guest exec is intercepted.

---

# 2. Repository

Official repository:

```text
https://github.com/google/gvisor
```

Clone and create an experiment branch:

```bash
git clone https://github.com/google/gvisor.git
cd gvisor

git rev-parse HEAD
git checkout -b experiment/synchronous-exec-policy
```

Record the starting commit in:

```text
docs/exec-policy-base-commit.txt
```

At the time this kickoff was prepared, the observed repository head was:

```text
3eae2d1608491f671e75f0f8ae4bf39a563c5ddb
```

Do not blindly depend on that commit remaining current. Pin whichever commit was actually cloned and include it in every experiment report.

gVisor primarily uses Bazel, with its Makefile wrapping builds and tests in the project’s build container. The official repository documents:

```bash
make copy TARGETS=runsc DESTINATION=bin/
make unit-tests
make tests
make test TARGETS="//some/package:test_target"
```

The repository supports Linux AMD64 and ARM64 builds.

Before editing anything, read:

```text
AGENTS.md
CONTRIBUTING.md
README.md
pkg/sentry/seccheck/README.md
pkg/sentry/kernel/README.md
```

The repository’s own `AGENTS.md` identifies `pkg/sentry` as the core application-kernel code, `pkg/sentry/syscalls` as individual Linux syscall implementations, and `runsc` as the OCI runtime.

---

# 3. Key discovery: most of the hook already exists

Do not begin by creating a new syscall interceptor.

gVisor already has a runtime security-check framework named:

```text
pkg/sentry/seccheck
```

Its `Sink` interface contains:

```go
Execve(
    ctx context.Context,
    fields seccheck.FieldSet,
    info *pb.ExecveInfo,
) error
```

A non-nil error returned by a sink immediately fails the checked operation and prevents later sinks from running. This is explicitly part of the sink API contract.

The existing exec path is:

```text
guest execve or execveat
        ↓
gVisor copies pathname, argv and env from guest memory
        ↓
Task.Execve stores those copied Go values
        ↓
LoadTaskImage resolves and loads the executable
        ↓
sentry/execve seccheck point fires
        ↓
all configured sinks run
        ↓
a sink may return an error
        ↓
only after successful sinks does gVisor commit the new task image
```

The syscall implementation copies `argv` and `envv` using `CopyInVector()` before passing them to `Task.Execve()`. This means the policy does not need to read mutable guest pointers or solve the seccomp/ptrace TOCTOU problem.

In `pkg/sentry/kernel/task_exec.go`, the current code:

1. Stores `argv`, `envv`, pathname, flags and the executable description.
2. Resolves and loads the pending `TaskImage`.
3. Builds `ExecveInfo`.
4. Calls every seccheck sink.
5. Converts a sink error into a syscall failure.
6. Only later switches the task to the new image.

This is the primary implementation path.

---

# 4. Relevant source map

Study these files first.

## Guest syscall handlers

```text
pkg/sentry/syscalls/linux/sys_thread.go
```

Relevant functions:

```go
func Execve(...)
func Execveat(...)
func execveat(...)
```

These functions:

* Copy the guest pathname
* Copy `argv`
* Copy `envv`
* Resolve `execveat()` directory-FD cases
* Pass copied values into `Task.Execve()`

The current limits include a total argument/environment size of 2 MiB and a per-element maximum based on page size.

## Exec lifecycle

```text
pkg/sentry/kernel/task_exec.go
```

Relevant symbols:

```go
func (t *Task) Execve(...)
type runExecveAfterExecveCredsLock
func (r *runExecveAfterExecveCredsLock) execute(...)
func (r *runExecveAfterExecveCredsLock) execveWithImage(...)
func getExecveSeccheckInfo(...)
```

`getExecveSeccheckInfo()` already builds an event containing arguments and executable metadata. It can collect inode, ownership, mode, ctime, overlay-layer state, SHA-256, and standard-FD information.

## Security-check framework

```text
pkg/sentry/seccheck/seccheck.go
pkg/sentry/seccheck/metadata.go
pkg/sentry/seccheck/README.md
```

Important types:

```go
type Sink interface
type SinkDefaults struct
type SinkDesc struct
type PointReq struct
type SessionConfig struct
```

`SinkDesc.Setup` runs outside the sandbox. It may open or connect a resource and return an `*os.File`; runsc then donates that file descriptor to the sandbox and passes it to the sink’s `New` function. This is ideal for connecting the Sentry to an external policy daemon without letting the Sentry freely open host sockets.

## Existing asynchronous remote sink

```text
pkg/sentry/seccheck/sinks/remote/
```

Relevant files:

```text
remote.go
README.md
wire/wire.go
server/server.go
```

The existing remote sink uses:

```text
AF_UNIX
SOCK_SEQPACKET
Protocol Buffers
one connection per sandbox
```

It is intentionally asynchronous and drops events rather than blocking the workload, so do not change its semantics. Use it as a protocol and lifecycle reference for a new synchronous sink.

The remote sink’s security documentation states that the external process must distrust all data from the Sentry, enforce hard size limits, and use separate sandbox connections so one sandbox cannot corrupt another sandbox’s stream. Preserve those assumptions for the policy daemon.

## Sink registration

```text
runsc/boot/seccheck.go
```

Existing sinks are registered using blank imports:

```go
_ "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/null"
_ "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/remote"
```

Add the new sink here:

```go
_ "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy"
```

The file also loads the pod-init configuration and donates sink file descriptors into the Sentry.

## Event schema

```text
pkg/sentry/seccheck/points/sentry.proto
```

`ExecveInfo` currently includes:

```text
context_data
binary_path
argv
env
binary_mode
binary_uid
binary_gid
binary_sha256
binary_overlayfs_upper
binary_overlayfs_lower
binary_ino
binary_ctime
stdin
stdout
stderr
```

---

# 5. Proposed architecture

Create a new synchronous sink:

```text
pkg/sentry/seccheck/sinks/execpolicy/
```

Suggested layout:

```text
pkg/sentry/seccheck/sinks/execpolicy/
├── BUILD
├── execpolicy.go
├── execpolicy_test.go
├── protocol.proto
├── protocol/
│   └── generated protobuf files
├── wire/
│   ├── wire.go
│   └── wire_test.go
├── server/
│   ├── server.go
│   └── server_test.go
└── test/
    └── policy_server.go
```

The sink should register itself as:

```go
const name = "execpolicy"
```

Conceptual registration:

```go
func init() {
    seccheck.RegisterSink(seccheck.SinkDesc{
        Name:  name,
        Setup: setupSink,
        New:   newSink,
    })
}
```

The sink should embed:

```go
seccheck.SinkDefaults
```

and override at least:

```go
func (s *sink) Execve(
    ctx context.Context,
    fields seccheck.FieldSet,
    info *pb.ExecveInfo,
) error
```

Later, it should also override:

```go
func (s *sink) ContainerStart(
    ctx context.Context,
    fields seccheck.FieldSet,
    info *containerpb.Start,
) error
```

to cover the initial OCI container process, which may not be the result of a guest `execve()`.

---

# 6. Two-stage implementation strategy

## Stage A: in-process hardcoded sink

First prove that the existing hook can deny execution.

Do not implement IPC yet.

Create an `execpolicy` sink whose `Execve()` method searches every argument for:

```text
AGENTEXEC_TEST_DENY
```

Conceptual code:

```go
func (s *sink) Execve(
    _ context.Context,
    _ seccheck.FieldSet,
    info *pb.ExecveInfo,
) error {
    for _, arg := range info.Argv {
        if strings.Contains(arg, "AGENTEXEC_TEST_DENY") {
            return linuxerr.EACCES
        }
    }
    return nil
}
```

Use the correct gVisor error type expected by the calling path. Verify whether returning `linuxerr.EACCES` directly is appropriate or whether a wrapper is required.

The first integration test must prove:

```bash
sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'
```

returns `EACCES` and prints neither marker.

Do not proceed to networking or human approval until this passes.

## Stage B: synchronous external policy daemon

Replace the hardcoded decision with a request-response protocol over a donated Unix-domain socket.

The flow should be:

```text
runsc setup outside sandbox
        ↓
connects to execpolicyd UDS
        ↓
connected FD donated to Sentry
        ↓
guest attempts exec
        ↓
ExecveInfo created
        ↓
execpolicy sink sends request
        ↓
sink blocks waiting for response
        ↓
ALLOW → return nil
DENY  → return configured Linux error
```

Use:

```text
AF_UNIX
SOCK_SEQPACKET
```

to preserve message boundaries.

The existing remote sink and server implementations are concrete examples of socket creation, handshake, protobuf framing and per-sandbox connections.

---

# 7. Protocol

Create a separate protocol rather than modifying the asynchronous remote-event protocol.

Suggested protobuf:

```proto
syntax = "proto3";

package gvisor.execpolicy;

import "pkg/sentry/seccheck/points/common.proto";
import "pkg/sentry/seccheck/points/sentry.proto";
import "pkg/sentry/seccheck/points/container.proto";

message Handshake {
  uint32 protocol_version = 1;
  string implementation = 2;
}

enum RequestKind {
  REQUEST_KIND_UNSPECIFIED = 0;
  REQUEST_KIND_EXECVE = 1;
  REQUEST_KIND_CONTAINER_START = 2;
}

message ExecRequest {
  uint64 request_id = 1;
  RequestKind kind = 2;

  gvisor.sentry.ExecveInfo execve = 3;
  gvisor.container.Start container_start = 4;

  int64 monotonic_timestamp_ns = 5;
}

enum Decision {
  DECISION_UNSPECIFIED = 0;
  DECISION_ALLOW = 1;
  DECISION_DENY = 2;
}

message ExecResponse {
  uint64 request_id = 1;
  Decision decision = 2;

  int32 errno = 3;
  string rule_id = 4;
  string reason = 5;
}
```

Protocol rules:

1. Every request has a unique nonzero request ID.
2. Every response must match an outstanding request.
3. Unknown request IDs are protocol errors.
4. Duplicate responses are protocol errors.
5. `ALLOW` must use errno `0`.
6. `DENY` initially supports only:

   * `EACCES`
   * `EPERM`
   * `ETIMEDOUT`
7. Unknown decisions fail according to configured fail mode.
8. Enforce hard maximum packet sizes.
9. Never deserialize unbounded protobuf messages.
10. Never trust path, argument, context or reason strings.
11. Do not send environment variables by default.

Although the existing `ExecveInfo` always contains `Env`, the new sink should construct a sanitized request and omit or clear it unless:

```json
"include_env": true
```

Environment variables frequently contain API keys, tokens and credentials.

---

# 8. Sink configuration

Use the existing seccheck session mechanism and `--pod-init-config`.

Suggested configuration:

```json
{
  "trace_session": {
    "name": "Default",
    "points": [
      {
        "name": "sentry/execve",
        "optional_fields": [
          "binary_info"
        ],
        "context_fields": [
          "time",
          "thread_id",
          "group_id",
          "parent_thread_group_id",
          "container_id",
          "credentials",
          "cwd",
          "process_name"
        ]
      },
      {
        "name": "container/start",
        "context_fields": [
          "time",
          "thread_id",
          "group_id",
          "container_id",
          "credentials",
          "cwd",
          "process_name"
        ]
      }
    ],
    "sinks": [
      {
        "name": "execpolicy",
        "config": {
          "endpoint": "/policy/execpolicy.sock",
          "mode": "enforce",
          "timeout": "5m",
          "connect_timeout": "10s",
          "include_env": false,
          "include_binary_sha256": false,
          "max_request_bytes": 4194304,
          "max_reason_bytes": 4096
        },
        "ignore_setup_error": false
      }
    ]
  }
}
```

The current seccheck configuration model already supports named points, optional fields, context fields, sinks, sink-specific configuration, and startup-time installation through `--pod-init-config`. Startup installation is preferred because it prevents early events from being missed.

The existing example configuration is:

```text
examples/seccheck/pod_init.json
```

---

# 9. Failure modes

Support these modes.

## Enforce

```text
policy timeout       → deny
policy disconnect    → deny
malformed response   → deny
oversized request    → deny
serialization error  → deny
unknown decision     → deny
```

## Audit

```text
policy timeout       → log and allow
policy disconnect    → log and allow
malformed response   → log and allow
```

## Disabled

The sink is not configured.

Default the experiment to:

```text
mode = enforce
```

Do not use `ignore_setup_error: true` in enforce-mode tests.

The sink’s `Stop()` implementation must:

* Close the endpoint
* Wake all waiting requests
* Cause outstanding enforce-mode requests to fail
* Prevent new requests from blocking forever

---

# 10. Concurrency model

Multiple guest tasks may attempt exec concurrently.

Implement this in two steps.

## Initial implementation

Serialize all request-response transactions with one mutex:

```go
type sink struct {
    seccheck.SinkDefaults

    mu       sync.Mutex
    endpoint *fd.FD
    nextID   atomicbitops.Uint64
}
```

Inside `Execve()`:

```text
lock
send request
read matching response
unlock
```

This is simple and sufficient to prove the design.

Document that one human approval blocks later exec requests in the same sandbox.

## Multiplexed implementation

Later add:

* One dedicated response-reader goroutine
* Monotonic request IDs
* A pending-request map
* One response channel per request
* Concurrent request writes protected by a write mutex
* Independent deadlines
* Cancellation when the task is killed
* Connection-failure fan-out to every waiter

Conceptual state:

```go
type pendingRequest struct {
    response chan responseResult
}

type sink struct {
    writeMu sync.Mutex

    pendingMu sync.Mutex
    pending   map[uint64]*pendingRequest

    nextID atomicbitops.Uint64
    closed chan struct{}
}
```

Do not multiplex until the serialized implementation and denial semantics are covered by tests.

---

# 11. Why this path avoids the ptrace race

The policy must operate on gVisor-owned values, not pointers in guest memory.

The guest syscall handler already performs:

```go
pathname, err := t.CopyInString(...)
argv, err = t.CopyInVector(...)
envv, err = t.CopyInVector(...)
```

before calling `Task.Execve()`.

The resulting values are Go strings and slices owned by the Sentry.

Therefore:

* Another guest thread cannot rewrite the approved `argv` after capture.
* No remote-memory reader is required.
* No process-tree freeze is required.
* No ptrace register manipulation is required.
* `execve()` and `execveat()` share the same internal policy path.
* The policy response applies to the same copied arguments used to construct the pending process image.

The executable is represented by an opened gVisor `FileDescription`, not merely a user-provided path string. The existing exec event can stat or hash that file before the image is committed.

---

# 12. Hook placement validation

Before relying on the existing checkpoint, add tests proving all of these:

1. The new executable has not executed before `Sink.Execve()` is called.
2. A sink error prevents the task-image switch.
3. A sink error preserves the old process image.
4. The caller receives the intended errno.
5. Other threads have not yet been destroyed unnecessarily on denial.
6. A denied exec does not emit `PTRACE_EVENT_EXEC`.
7. A denied exec closes or releases the pending `TaskImage`.
8. Repeated denied execs do not leak:

   * file descriptions
   * memory managers
   * credentials
   * references
   * goroutines
9. Signal interruption behaves consistently with normal failed exec.
10. Checkpoint failure during a multithreaded exec leaves the original program usable.

The current hook occurs after `LoadTaskImage()` but before thread-group sibling destruction and task-image installation. Confirm that this remains true at the pinned commit and guard it with tests.

---

# 13. Shell invocation extraction

The policy daemon—not the Sentry—should recognize embedded programs.

For POSIX-style shells, support:

```text
sh -c PROGRAM
sh -lc PROGRAM
bash -c PROGRAM
bash -lc PROGRAM
bash -xec PROGRAM
dash -c PROGRAM
zsh -c PROGRAM
busybox sh -c PROGRAM
```

Do not assume the source is always `argv[2]`.

Implement option parsing that handles:

```text
-c
-lc
-xec
--command
--
```

Preserve positional parameters:

```bash
sh -c 'echo "$0" "$1"' custom-zero custom-one
```

Extract:

```text
program: echo "$0" "$1"
$0: custom-zero
$1: custom-one
```

Classify the request as:

```go
type EmbeddedLanguage int

const (
    EmbeddedUnknown EmbeddedLanguage = iota
    EmbeddedPOSIXShell
    EmbeddedBash
    EmbeddedZsh
    EmbeddedPowerShell
    EmbeddedPython
    EmbeddedJavaScript
    EmbeddedRuby
    EmbeddedPerl
)
```

Do not depend exclusively on executable basename. A downloaded or renamed shell may still present a `-c` program.

For unknown executables, optionally inspect command-bearing options:

```text
-c
--command
-Command
-EncodedCommand
-e
```

and attempt syntax classification.

---

# 14. Tree-sitter integration

Keep parsing outside gVisor.

The Sentry should:

* Capture the exact execution request
* Send it
* Block
* Apply the returned decision

The external policy daemon should:

* Recognize the interpreter invocation
* Extract the complete source argument
* Parse the source
* Evaluate policy
* Return one decision for the entire execution

For:

```bash
sh -c 'echo foo && ls bar && rm blah'
```

the parser must evaluate the complete source as one program.

If any prohibited command exists anywhere in the parsed root tree:

```text
DENY the original sh exec
```

Nothing in the compound shell program runs.

Initial parser rule:

```text
deny a shell program containing a literal command node named:
AGENTEXEC_TEST_DENY
```

Then add realistic rules for:

```text
rm
git push
git reset --hard
curl
wget
sudo
mount
nsenter
docker
podman
```

Track resolution quality:

```go
type Resolution int

const (
    ResolutionFullyResolved Resolution = iota
    ResolutionPartiallyResolved
    ResolutionIndeterminate
)
```

Policy may choose:

```text
fully resolved      → normal rules
partially resolved  → human approval
indeterminate       → human approval or deny
```

---

# 15. Coverage cases

## Node.js

Test:

```javascript
import {
    exec,
    execFile,
    spawn,
    spawnSync
} from "node:child_process"

exec("echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER")

spawn(
    "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER",
    [],
    { shell: true }
)

execFile(
    "/bin/sh",
    [
        "-c",
        "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"
    ]
)

spawn(
    "/bin/bash",
    [
        "-lc",
        "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"
    ]
)

spawn("/usr/bin/git", ["status"])
```

Node documents that `exec()` launches a shell and that the Unix default shell is `/bin/sh`; direct `spawn()` and `execFile()` normally invoke the executable directly unless shell mode is requested.

Record the actual gVisor exec events rather than assuming Node’s implementation details remain identical forever.

## Bun

Test:

```typescript
const process = Bun.spawn([
    "/bin/sh",
    "-c",
    "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"
])

await process.exited
```

Also test:

```text
Bun.spawn
Bun.spawnSync
node:child_process under Bun
bun run package scripts
Bun Shell
```

Record which Bun Shell operations remain internal to the Bun process and which cause guest execs.

## Native APIs

Test:

```text
execve
execveat
fexecve
posix_spawn
posix_spawnp
system
popen
execvp
execlp
```

All routes that eventually invoke guest exec must reach the same sink.

## Executable aliases

Test:

```bash
cp /bin/bash /tmp/not-bash

/tmp/not-bash \
    -c \
    'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'
```

Also test:

```text
symlinked executable
hard-linked executable
argv[0] spoofing
/proc/self/fd/N execution
execveat with AT_EMPTY_PATH
memfd execution, if supported by gVisor
BusyBox multicall invocation
```

## Shebang scripts

Test:

```bash
cat >/tmp/test-script <<'EOF'
#!/bin/sh
echo BEFORE
echo AGENTEXEC_TEST_DENY
echo AFTER
EOF

chmod +x /tmp/test-script
/tmp/test-script
```

Determine what the existing event reports as:

* `binary_path`
* `argv`
* executable inode
* executable digest
* interpreter path

The current event intentionally retains the first executable file opened while interpreter scripts are resolved. Confirm whether that means the script, the interpreter, or both are needed in a new schema.

For Phase 1, full script-content approval is not required.

For Phase 2, add one of:

```text
bounded script content in the request
script SHA-256 plus policy-side content lookup
interpreter-chain records
separate script and interpreter identities
```

Never send unbounded file content.

## Initial container process

Test a container whose OCI entrypoint is directly:

```text
/bin/sh -c "echo BEFORE && ..."
```

The initial process may be represented by `container/start`, whose schema already includes:

```text
id
cwd
args
env
terminal
```

Add equivalent approval to `ContainerStart()` so the initial process cannot bypass the exec policy.

## `docker exec`

Test a new process injected into an existing gVisor container through:

```bash
docker exec ...
```

Determine whether it produces:

```text
container/start
sentry/execve
another runsc lifecycle event
```

Add coverage at the actual path observed.

---

# 16. External policy daemon

Create:

```text
examples/execpolicy/
```

Suggested files:

```text
examples/execpolicy/
├── BUILD
├── README.md
├── server.go
├── policy.go
├── protocol.go
└── server_test.go
```

The first daemon may be written in Go to reuse generated protobuf types and gVisor socket helpers.

Later, create a standalone Rust or C++ implementation if desired.

Responsibilities:

1. Listen on a Unix `SOCK_SEQPACKET` socket.
2. Perform version handshake.
3. Accept one connection per sandbox.
4. Validate every field and size.
5. Log the request.
6. Evaluate deterministic rules.
7. Optionally request human approval.
8. Return a correlated response.
9. Close connections cleanly.
10. Never depend on a process inside the blocked sandbox.

Example deterministic policy:

```text
if any argv item contains AGENTEXEC_TEST_DENY:
    deny EACCES
else:
    allow
```

Human approval mode should use a request lifecycle such as:

```text
Pending
Approved
Denied
Expired
Cancelled
```

When the guest task is killed or the sandbox exits, the pending request should be cancelled if possible.

---

# 17. Human-approval behavior

A blocked exec may remain pending while a user decides.

Configuration:

```json
{
  "human_approval": true,
  "timeout": "5m",
  "timeout_decision": "deny"
}
```

The policy daemon should expose request details such as:

```text
container ID
guest PID/TID
parent guest PID
working directory
process name
executable path
executable digest
argv
extracted shell source
parsed command tree summary
matching policy rules
```

Do not expose environment variables unless explicitly enabled.

The Sentry must not process UI logic. It should only wait for the protocol response.

---

# 18. Test strategy for agents running on Windows, macOS, or Linux

All source builds and tests should be launched through Docker.

## Build

From any supported host shell:

```bash
docker build ...
```

or use gVisor’s existing Makefile wrappers:

```bash
make copy TARGETS=runsc DESTINATION=bin/
make test TARGETS="//pkg/sentry/seccheck/sinks/execpolicy:all"
```

The official build flow wraps Bazel dependencies in a build container, so a Linux workstation is not required merely to compile the fork.

## Unit tests

Unit tests for:

* protocol encoding
* response validation
* timeout handling
* sink behavior
* policy parsing
* request sanitization

must run in the gVisor build container on every host OS.

## Integration harness option A: rootless `runsc do`

Attempt a direct experiment using:

```bash
runsc --rootless --network=none do ...
```

Current gVisor documentation states that built-in `--rootless` mode is mainly intended for `runsc do`; it does not support the standard `create` path and has network limitations. That is acceptable for local exec-policy tests that need no network.

Run this inside a Linux test container when required.

Do not use `runsc do` for final security validation because it exposes the host filesystem read-only by default as a convenience. Use it only for functional exec-policy testing.

## Integration harness option B: direct OCI bundle

Inside a privileged or suitably configured Linux lab container:

1. Build the forked `runsc`.
2. Create a minimal OCI bundle.
3. Build or extract a root filesystem.
4. Launch using the forked `runsc` directly.
5. Pass the pod-init policy configuration.
6. Run the shell-denial tests.

This avoids modifying the outer Docker daemon.

## Integration harness option C: nested Docker daemon

Create a disposable Linux lab container that:

1. Runs `dockerd`.
2. Installs the forked `runsc` as a runtime.
3. Restarts only the nested daemon.
4. Runs:

```bash
docker run --runtime=runsc-execpolicy ...
```

This gives the most representative Docker CLI integration test without requiring changes to the user’s outer Docker daemon.

The harness may initially require:

```text
--privileged
```

because it is a disposable development environment, not the production sandbox.

The agent must report which harnesses work under:

```text
Docker Desktop on Windows
Docker Desktop on macOS
Docker Engine on Linux
```

The agent must not assume all three provide identical nested-kernel functionality.

## Integration harness option D: native Docker runtime registration

Where the Docker daemon environment is under direct administrative control, the standard gVisor flow is:

```bash
runsc install
restart Docker
docker run --runtime=runsc ...
```

This is the ordinary official integration path, but it is not required for the cross-platform experiment harness.

---

# 19. Required tests

## Unit tests

Test:

* Allow response
* Deny response
* Invalid errno
* Unknown decision
* Wrong request ID
* Duplicate response
* Malformed protobuf
* Packet too large
* Timeout
* Disconnect before response
* Disconnect during response
* Sink stop with pending request
* Concurrent calls
* Environment redaction
* Argument-size limits
* Non-UTF-8 handling assumptions

Note that gVisor currently stores exec arguments as Go strings. Document how arbitrary non-UTF-8 Linux argument bytes are represented and whether exact byte preservation requires a schema change.

## Kernel/task tests

Add tests around `Task.Execve()` proving:

* Sink denial prevents image installation.
* The original task remains operational.
* Correct errno is returned.
* No leaked references exist.
* Multithreaded denied exec is safe.
* Exec through `execveat()` behaves identically.
* An allowed exec remains Linux-compatible.

## Integration tests

Required commands:

```bash
/bin/sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'
/bin/bash -lc 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'
/bin/true
/usr/bin/env sh -c 'echo AGENTEXEC_TEST_DENY'
```

Required assertions:

```text
denied source prints no partial output
allowed command still runs
caller observes EACCES
subsequent allowed exec still works
policy daemon remains connected
request contains complete argv
```

## Node tests

Run all `child_process` variants.

## Bun tests

Run native spawn, Node-compat APIs, package scripts and Bun Shell experiments.

## Concurrency tests

Start hundreds of guest tasks attempting exec concurrently.

Test:

* Serialized MVP
* Multiplexed protocol
* One delayed human decision
* Policy server restart
* Sandbox termination with pending decisions
* Request ID wraparound assumptions
* Backpressure
* Slow readers
* Slow writers

---

# 20. Performance measurements

Compare:

```text
unmodified gVisor
fork with sink disabled
fork with in-process allow
fork with synchronous local-daemon allow
fork with Tree-sitter policy
fork with human approval disabled
```

Workloads:

```text
10,000 /bin/true execs
Node child_process spawn loop
Bun spawn loop
git status
npm test
TypeScript compilation
CMake build
Cargo build
agent startup
```

Measure:

```text
median exec latency
p95
p99
maximum
policy serialization time
socket round-trip time
parser time
Sentry memory
policy-daemon memory
```

The policy point is on the exec path, so even “allow everything” has measurable overhead. Keep SHA-256 collection disabled by default because the existing implementation reads the complete executable file to produce it.

---

# 21. Milestones

## Milestone 0: repository orientation

Deliver:

```text
docs/current-exec-flow.md
docs/seccheck-flow.md
docs/base-commit.txt
```

Document the exact current call graph.

## Milestone 1: hardcoded in-process denial

Implement `execpolicy` sink.

Deny `AGENTEXEC_TEST_DENY`.

Prove whole-shell rejection.

## Milestone 2: external synchronous protocol

Add UDS request-response.

No Tree-sitter yet.

## Milestone 3: container-start approval

Cover the initial OCI process and `docker exec` equivalent.

## Milestone 4: deterministic policy engine

Add executable-plus-argument rules.

## Milestone 5: shell source extraction

Recognize shell `-c` variants.

## Milestone 6: Tree-sitter

Evaluate complete shell source as one syntax tree.

## Milestone 7: human approval

Add correlated pending requests and timeouts.

## Milestone 8: script and interpreter-chain support

Capture or identify shebang scripts and their interpreters.

## Milestone 9: filesystem-event integration

Investigate sharing the policy transport and event model with the planned filesystem callbacks.

Do not couple exec approval to filesystem monitoring until exec denial is stable.

---

# 22. Acceptance criteria

The experiment is successful when:

1. Every guest `execve()` reaches the policy sink.
2. Every guest `execveat()` reaches the same policy sink.
3. The sink receives copied, stable `argv`.
4. Shell `-c` source arrives as one complete argument.
5. Denying `sh -c 'a && b && c'` prevents `a`.
6. Denying `bash -c 'a && b && c'` prevents `a`.
7. Downloading or renaming a shell does not bypass interception.
8. Directly executing a native binary is still intercepted.
9. `argv[0]` spoofing does not bypass interception.
10. `execveat(AT_EMPTY_PATH)` is covered.
11. Node `exec()` is covered.
12. Node `{ shell: true }` is covered.
13. Bun native process spawning is covered.
14. Initial container process approval is covered.
15. `docker exec`-style process creation is covered.
16. Policy-server failure obeys configured fail mode.
17. A denied exec returns a predictable Linux errno.
18. A denied exec leaves the original guest process usable.
19. Concurrent exec requests cannot consume one another’s responses.
20. No policy request includes environment variables by default.
21. Unit and build tests run from Docker on Windows, macOS and Linux hosts.
22. At least one direct gVisor integration harness runs from Docker without modifying the outer Docker daemon.

---

# 23. Reference packet

Repository:

```text
https://github.com/google/gvisor
```

Architecture:

```text
https://gvisor.dev/docs/
https://gvisor.dev/docs/architecture_guide/intro/
https://gvisor.dev/docs/architecture_guide/platforms/
```

Building:

```text
https://github.com/google/gvisor#installing-from-source
```

Docker integration:

```text
https://gvisor.dev/docs/user_guide/quick_start/docker/
```

Rootless testing:

```text
https://gvisor.dev/docs/user_guide/rootless/
```

Runtime monitoring:

```text
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/README.md
```

Exec implementation:

```text
https://github.com/google/gvisor/blob/master/pkg/sentry/syscalls/linux/sys_thread.go
https://github.com/google/gvisor/blob/master/pkg/sentry/kernel/task_exec.go
```

Security-check framework:

```text
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/seccheck.go
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/metadata.go
```

Exec event schema:

```text
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/points/sentry.proto
```

Existing remote sink:

```text
https://github.com/google/gvisor/tree/master/pkg/sentry/seccheck/sinks/remote
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/sinks/remote/README.md
https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/sinks/remote/server/server.go
```

Sink registration:

```text
https://github.com/google/gvisor/blob/master/runsc/boot/seccheck.go
```

Example init configuration:

```text
https://github.com/google/gvisor/blob/master/examples/seccheck/pod_init.json
```

---

# 24. First deliverable

Branch:

```text
experiment/synchronous-exec-policy
```

First demo:

```text
1. Build forked runsc.
2. Start deterministic policy server.
3. Launch a gVisor sandbox with execpolicy enabled.
4. Run:

   sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'

5. Show the policy request containing the complete argv.
6. Return DENY/EACCES.
7. Prove neither BEFORE nor AFTER was printed.
8. Run:

   sh -c 'echo ALLOWED'

9. Return ALLOW.
10. Prove ALLOWED was printed.
```

Required structured log:

```json
{
  "requestId": 1,
  "kind": "execve",
  "containerId": "...",
  "binaryPath": "/usr/bin/dash",
  "argv": [
    "sh",
    "-c",
    "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"
  ],
  "decision": "deny",
  "errno": "EACCES",
  "ruleId": "test-marker"
}
```

Do not begin by modifying the systrap platform, syscall dispatch tables, guest-memory machinery, or host seccomp rules.

Start with the existing `sentry/execve` seccheck point. It is already positioned to provide stable arguments and abort the pending guest exec.

