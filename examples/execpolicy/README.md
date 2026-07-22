# execpolicy example daemon

A synchronous exec-approval daemon for gVisor's `execpolicy` seccheck sink.

The sink (in `pkg/sentry/seccheck/sinks/execpolicy`) runs on the guest exec path
inside the Sentry. For every guest `execve()` / `execveat()` (and the initial
`container/start` process) it sends a request to this daemon over an AF_UNIX
`SOCK_SEQPACKET` socket and **blocks** until the daemon answers `ALLOW` or
`DENY`. A denied exec never runs: the sink returns the configured errno and
gVisor aborts the exec before installing the new task image.

## What the daemon decides

`policy/` implements a deterministic engine that:

1. Denies the acceptance marker `AGENTEXEC_TEST_DENY` anywhere in the argv or in
   an embedded shell program.
2. Recognizes embedded shell invocations (`sh -c`, `bash -lc`, `bash -xec`,
   `dash -c`, `zsh -c`, `--command`, `busybox sh -c`, renamed/downloaded
   shells), extracts the complete `-c` program, and evaluates it as one unit —
   so a denied command **anywhere** in a compound program (`a && rm -rf / && b`)
   denies the whole exec and nothing in it runs.
3. Denies a small command denylist (`rm`, `curl`, `wget`, `sudo`, `mount`,
   `nsenter`, `docker`, `podman`) and dangerous git subcommands
   (`git push`, `git reset --hard`), whether invoked directly or inside a shell
   program.

The shell/command analysis is intentionally a lightweight approximation and is
the seam where a full tree-sitter parse would slot in later. It never runs
inside the Sentry.

## Build and run

```bash
# Build the daemon.
make copy TARGETS=//examples/execpolicy:execpolicy DESTINATION=bin/

# Start it, listening on the socket referenced by pod_init.json.
bin/execpolicy --endpoint /tmp/execpolicy.sock
```

Each decision is logged as one structured JSON line, e.g.:

```json
{"requestId":1,"kind":"execve","containerId":"...","binaryPath":"/usr/bin/dash",
 "argv":["sh","-c","echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"],
 "decision":"deny","errno":"EACCES","ruleId":"test-marker",
 "embeddedLang":"posix-shell","resolution":"fully-resolved",
 "shellProgram":"echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"}
```

## Run a container with this as the runtime

The sink is installed by pointing runsc at `pod_init.json` (in this directory)
via `--pod-init-config`, which enables the `execpolicy` sink on the
`sentry/execve` and `container/start` points in `enforce` mode. The sink's
`Setup` connects to the daemon's socket **on the host** (outside the sandbox)
at boot and donates the connected fd into the Sentry — so the daemon must be
running and the `endpoint` in `pod_init.json` must match before any container
starts.

### As a Docker runtime (`docker run --runtime=…`)

```bash
# 1. Install the forked runsc + this daemon on the host.
cp bazel-bin/runsc/runsc_/runsc /usr/local/bin/runsc
cp bazel-bin/examples/execpolicy/execpolicy_/execpolicy /usr/local/bin/
install -D examples/execpolicy/pod_init.json /etc/execpolicy/pod_init.json
# pod_init.json references "endpoint": "/tmp/execpolicy.sock"; keep them in sync.

# 2. Start the policy daemon before any container starts.
execpolicy --endpoint /tmp/execpolicy.sock &

# 3. Register a runtime that passes --pod-init-config. Add to
#    /etc/docker/daemon.json:
#    {
#      "runtimes": {
#        "runsc-execpolicy": {
#          "path": "/usr/local/bin/runsc",
#          "runtimeArgs": ["--pod-init-config=/etc/execpolicy/pod_init.json"]
#        }
#      }
#    }
systemctl restart docker

# 4. Run a container with it.
docker run --rm --runtime=runsc-execpolicy alpine \
  sh -c 'echo AGENTEXEC_TEST_DENY'   # denied: sh never runs the program
docker run --rm --runtime=runsc-execpolicy alpine \
  sh -c 'echo hello'                 # allowed: prints hello
```

`runsc install` can generate the daemon.json entry for you (as `runsc`); edit
the generated entry to add the `--pod-init-config` runtimeArg.

> **Verification status:** the runtime is verified end-to-end via `runsc do`
> (rootless) in `test/run-demo.sh` and the breakout suite in
> `test/run-breakout.sh`. The `runsc install` + `docker run --runtime` path
> above is the standard gVisor registration flow but has **not** yet been run
> live here (acceptance criterion 15). Treat it as unverified until exercised.

### Rootless, no Docker (`runsc do`)

```bash
execpolicy --endpoint /tmp/execpolicy.sock &
runsc --rootless --network=none --pod-init-config=examples/execpolicy/pod_init.json \
  do sh -c 'echo AGENTEXEC_TEST_DENY'
```

See `test/run-demo.sh` (functional) and `test/run-breakout.sh` (security) for
scripted end-to-end demonstrations, and `docs/exec-policy-status.md` for the
full test inventory and reproduce commands.

## Configuration

The sink config (in `pod_init.json`) supports:

| key                     | default   | meaning                                             |
|-------------------------|-----------|-----------------------------------------------------|
| `endpoint`              | —         | daemon socket path                                  |
| `mode`                  | `enforce` | `enforce` (fail closed), `audit` (fail open), `disabled` |
| `timeout`               | `5m`      | max wait for a decision before failing per mode     |
| `connect_timeout`       | `10s`     | max wait to connect + handshake at startup          |
| `include_env`           | `false`   | forward env vars (off by default: they carry secrets)|
| `include_binary_sha256` | `false`   | forward the executable SHA-256 (reads the whole file)|
| `max_request_bytes`     | `4194304` | hard cap on a single message                        |
| `max_reason_bytes`      | `4096`    | cap on logged rule/reason strings                   |

## Failure modes

- **enforce** (default): timeout, disconnect, malformed/oversized response,
  disallowed errno, or unknown decision all **deny** with `EACCES`.
- **audit**: the same failures are logged and **allowed**.
- **disabled**: the sink is a no-op.
