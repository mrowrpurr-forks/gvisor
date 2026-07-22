# Current guest exec flow (verified at base commit)

Base commit: `3eae2d1608491f671e75f0f8ae4bf39a563c5ddb` (see
`docs/exec-policy-base-commit.txt`).

This documents the exact call graph that the execpolicy sink hooks into, as read
from the source at the pinned commit. The load-bearing claim for the whole
design — that the `sentry/execve` seccheck point fires **after** the new image
is loaded but **before** it is committed — is confirmed below with file/line
references.

## Syscall entry

`pkg/sentry/syscalls/linux/sys_thread.go`

`Execve` / `Execveat` → `execveat(...)`:

1. Copies the pathname with `t.CopyInString(...)`.
2. Copies the argument vector with `t.CopyInVector(...)`.
3. Copies the environment with `t.CopyInVector(...)`.
4. Resolves the `execveat()` dirfd / `AT_EMPTY_PATH` cases.
5. Calls `t.Execve(argv, envv, flags, pathname, executable, closeOnExec)`.

By the time `Task.Execve` runs, `argv`/`envv`/`pathname` are **Sentry-owned Go
values**. This is why the policy does not face the seccomp/ptrace TOCTOU
problem: another guest thread cannot rewrite the approved argv after capture.

## Task.Execve state machine

`pkg/sentry/kernel/task_exec.go`

`Task.Execve` (line ~100) does not switch images inline. It:

1. Acquires the execve/PTRACE_ATTACH serialization lock
   (`execveCredsMutexStartLock`).
2. Stashes the copied args into `runExecveAfterExecveCredsLock` and returns it as
   the next task run state.

`runExecveAfterExecveCredsLock.execute` (line ~134):

1. Computes creds / privilege-gain constraints.
2. Builds `loader.LoadArgs`. When `seccheck.PointExecve` is enabled, installs an
   `AfterOpen` hook that retains the **first** executable file opened (so that
   for an interpreter script, the script file is captured).
3. Calls `t.Kernel().LoadTaskImage(t, loadArgs)` → produces a **pending**
   `*TaskImage` (loaded, **not** installed).
4. Calls `execveWithImage(...)`.

## The hook point (confirmed placement)

`runExecveAfterExecveCredsLock.execveWithImage` (line ~215):

```go
cu := cleanup.Make(func() { newImage.release(t) })   // (A)
cu.Add(func() { t.releaseExecveCredsLocks() })
defer cu.Clean()

if seccheck.Global.Enabled(seccheck.PointExecve) {    // (B)
    mask, info := getExecveSeccheckInfo(t, r.argv, r.envv, r.executable, r.pathname)
    if err := seccheck.Global.SentToSinks(func(c seccheck.Sink) error {
        return c.Execve(t, mask, info)                // (C) our sink runs here
    }); err != nil {
        return t.doSyscallError(err)                  // (D) errno to guest
    }
}

// ... thread-group bookkeeping ...
t.tg.execing = t                                      // (E)
// kill siblings, then:
cu.Release()                                          // (F)
return &runExecveAfterSiblingExitStop{newImage, ...}
```

Key facts, in order:

- **(C) is where each sink's `Execve` runs.** `SentToSinks` calls sinks in
  registration order and stops at the first non-nil error.
- **(D)** A sink error becomes `t.doSyscallError(err)` — the guest syscall
  returns that error's errno. `EACCES` from the sink → `EACCES` to the guest.
- **(A)+(F)** The cleanup `cu` releases the pending image (`newImage.release`)
  and the creds locks. `cu.Release()` (F) is only reached **after** the seccheck
  passes. So on the error path (D), `defer cu.Clean()` runs and the pending image
  is released and locks dropped — **no image is committed and nothing leaks.**
- **(E)** Sibling-thread destruction (`t.tg.execing = t`, `sibling.killLocked()`)
  happens **after** the seccheck. So a denied exec does **not** kill the other
  threads in the group; the original multithreaded process remains intact.
- Image installation, `promoteLocked`, `PTRACE_EVENT_EXEC`
  (`t.ptraceExec(oldTID)`), FD-table fork/close-on-exec, and MM switch all live
  in the **later** `runExecveAfterSiblingExitStop.execute` state, which is never
  reached on denial.

## Consequence for the policy

Returning a non-nil error from `Sink.Execve` (specifically `linuxerr.EACCES`):

- Aborts the exec before the new program runs a single instruction.
- Delivers a deterministic errno to the caller.
- Leaves the original process image usable.
- Does not emit `PTRACE_EVENT_EXEC`.
- Releases the pending `TaskImage` and the execve creds locks via the existing
  `cleanup` path (no FD/MM/cred/reference leak introduced by denial).
- Applies identically to `execve()` and `execveat()` (shared internal path).

`getExecveSeccheckInfo` (line ~466) already assembles `argv`, `env`, binary
path, and — when the `binary_info` / `binary_sha256` / `fd_info` optional fields
are selected — mode/uid/gid/ino/ctime/overlay-layer/SHA-256/std-fd data plus the
requested context fields. The execpolicy sink consumes this and copies a
sanitized allowlist into its request.
