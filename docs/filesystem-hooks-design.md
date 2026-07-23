# Filesystem hooks: design notes & recommendations

Status: **design only — nothing implemented.** This captures the recommended
approach for adding an observation (and optionally blocking) hook system for
guest filesystem operations, building on the `execpolicy` sink already in this
fork. Read `docs/fork-changes.md` first for the exec-policy invariants that must
not regress.

Goal: let an external component see what container processes are doing on the
filesystem — reading, writing, stat-ing, creating, deleting, renaming — and
optionally block specific operations, the way `execpolicy` blocks exec.

## 1. Where to hook: the VFS layer

`pkg/sentry/vfs` is to filesystem operations what `kernel.Task.Execve` is to
exec — the single internal chokepoint every path funnels through, regardless of
which syscall the guest used. Hook there, not at syscall entry:

- Syscall entry can't cleanly see the *resolved* path, dentry, or inode, and
  many syscalls map to one logical operation (e.g. `open`/`openat`/`openat2`,
  `stat`/`fstatat`/`statx`). Hooking VFS gives one point per logical op and
  reuses gVisor's own resolution.
- gVisor already has raw *syscall* seccheck points (`syscall/open/enter`, etc.),
  but those are notification-only and syscall-shaped. Use them for cheap
  observation if that's all that's needed; use VFS points when you want resolved
  operands or blocking.

Candidate operations (VFS entry points): open/create, read, write, stat/getattr,
setattr (chmod/chown/truncate/utimes), unlink, rmdir, mkdir, rename, link,
symlink, readlink, getxattr/setxattr, mmap of a file.

## 2. Observation vs blocking is asymmetric — this is the key decision

### Observation-only: cheap, safe, do this first

Model it exactly on the existing async `remote` sink: fire-and-forget, serialize
the event, drop under backpressure so the workload never stalls. Adding
observation points is additive and low-risk. This can cover **every** operation,
including the hot ones.

### Blocking: expensive, and it is per-callsite work

A sink error only blocks an operation if the callsite **propagates that error
before the effect happens**. This is the exact lesson from `container/start` in
this fork: it was notification-only (the error was discarded *after* the process
was created) until `runsc/boot/loader.go` was changed to honor it *before*
`k.Start()`. See `docs/fork-changes.md`.

Consequences:

- You do **not** get blocking "for free" across all operations by adding one
  hook. Each operation you want to *block* needs its point placed where
  returning a non-nil error actually aborts the operation, before any state
  change (before the file is opened/created/unlinked/renamed).
- Confirm, per operation, that the VFS callsite returns the error to the guest
  syscall the way `Task.Execve` does. Some paths may commit state before a
  convenient hook point; those need care or can't be blocked cleanly.
- Blocking reuses the `execpolicy` synchronous transport (SOCK_SEQPACKET,
  sanitized request, enforce/audit/disabled fail modes). Don't reinvent it.

## 3. Performance is the binding constraint

Exec is rare; `read`/`write`/`stat` are among the hottest paths in the kernel. A
synchronous round-trip to an external daemon on every `read` would be
catastrophic (the exec point already has measurable overhead, and it fires
orders of magnitude less often).

Recommendations:

- **Never** put a synchronous/blocking hook on `read`/`write` in the hot loop.
- Blocking, if enabled, should be opt-in **per operation class** and realistically
  limited to the low-frequency "decision" operations: `open`/`create`, `unlink`,
  `rename`, `mkdir`, `rmdir`, `truncate`, xattr changes. These happen orders of
  magnitude less often than read/write and are where policy actually wants a say.
- Observation of hot ops (read/write) should be async and ideally
  sampled/batched, or gated behind an explicit "I really want per-read events"
  flag with documented cost.
- Keep expensive field collection (hashes, full-path resolution) opt-in, as the
  exec point already does with `binary_sha256`.

## 4. The decision to make before implementing

**Which operations need blocking vs. only observation?** This single answer sets
the scope:

- If the requirement is "watch everything, block a few decision ops"
  (open/unlink/rename), this is: a set of async observation points (moderate,
  additive work) + a handful of blocking points reusing the execpolicy transport
  (bounded per-callsite work).
- If the requirement is "be able to block *any* operation including read/write,"
  this is a much larger effort (per-callsite blocking hooks across the VFS
  surface) with a serious performance cost that likely makes it impractical for
  hot ops.

Recommended default: **observe broadly (async), block narrowly (sync, decision
ops only), reusing the execpolicy sink/transport.**

## 5. How this reuses the exec-policy work

- **Transport & protocol:** the `execpolicy` `wire`/`server` packages and the
  sanitized-request + fail-mode pattern transfer directly. A filesystem request
  is a different message type on the same shape of channel.
- **Sink framework:** add new seccheck `Point`s (in `pkg/sentry/seccheck`) for
  the fs operations and a new sink (or extend `execpolicy` into a combined
  policy sink). Observation-only sinks return nil; blocking sinks return an error
  at a callsite that propagates it.
- **Env/secret hygiene & bounded messages:** keep the same posture — explicit
  field allowlists, hard max message sizes, no unbounded content (never send
  full file contents; send paths/inodes/sizes, and hashes only on request).
- **Milestone 9 in the kickoff** anticipated sharing the transport and event
  model between exec and filesystem monitoring. That coupling is fine *after*
  exec denial is stable (it is), but keep the two policy domains independently
  configurable.

## 6. Regression safety

Whatever is added must not weaken the exec-policy invariants in
`docs/fork-changes.md`. In particular, if a combined sink is used, a filesystem
rule must not change the exec deny/allow path, and the live exec scripts
(`test/run-demo.sh`, `test/run-breakout.sh`) must still pass unchanged.
