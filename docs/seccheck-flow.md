# Seccheck sink framework (as used by execpolicy)

Base commit: `3eae2d1608491f671e75f0f8ae4bf39a563c5ddb`.

## Sink contract

`pkg/sentry/seccheck/seccheck.go`

```go
type Sink interface {
    Name() string
    Status() SinkStatus
    Stop()
    Clone(...) error
    Execve(ctx context.Context, fields FieldSet, info *pb.ExecveInfo) error
    ContainerStart(context.Context, FieldSet, *pb.Start) error
    // ... other points ...
}
```

The doc comment on `Sink` states the enforcement contract explicitly:

> Each Sink method X is called at checkpoint X; if the method may return a
> non-nil error and does so, it causes the checked operation to fail immediately
> (without calling subsequent Sinks) and return the error.

`SinkDefaults` provides no-op implementations of every method (returning nil),
so a sink overrides only the points it cares about. The execpolicy sink embeds
`SinkDefaults` and overrides `Execve`, `ContainerStart`, `Name`, and `Stop`.

`State.SentToSinks` iterates registered sinks in order and returns the first
non-nil error:

```go
func (s *State) SentToSinks(fn func(c Sink) error) error {
    for _, c := range s.getSinks() {
        if err := fn(c); err != nil {
            return err
        }
    }
    return nil
}
```

## Registration and setup

`pkg/sentry/seccheck/metadata.go`

- `RegisterSink(SinkDesc{Name, Setup, New})` registers a sink implementation
  (called from the sink package's `init`, wired via a blank import in
  `runsc/boot/seccheck.go`).
- `SinkDesc.Setup(config)` runs **outside** the sandbox. It may open/connect a
  resource and return an `*os.File`; runsc donates that fd into the sandbox and
  passes it to `New(config, endpoint *fd.FD)`. This is how the execpolicy sink
  gets a connected socket to the policy daemon without letting the Sentry open
  host sockets freely.

## Points and fields

The `sentry/execve` point (`PointExecve`) offers optional fields `binary_info`,
`binary_sha256`, `fd_info` and the standard context fields (`container_id`,
`thread_id`, `group_id`, `parent_thread_group_id`, `credentials`, `cwd`,
`process_name`, `time`, `is_exec_session`, …). The `container/start` point
(`PointContainerStart`) carries `id`, `cwd`, `args`, `env`, `terminal` plus
context.

Configuration is installed at startup through `--pod-init-config`
(`runsc/boot/seccheck.go: setupSeccheck`), which is preferred over runtime
installation because it prevents early events from being missed.

## Where execpolicy differs from the remote sink

`pkg/sentry/seccheck/sinks/remote/remote.go` is **asynchronous**: its `Execve`
serializes the point and returns nil immediately, dropping points under
backpressure so the workload is never blocked.

execpolicy is **synchronous**: its `Execve` sends a request and blocks on the
response, and returns the policy's error to abort the exec. It reuses the
remote sink's transport shape (AF_UNIX, SOCK_SEQPACKET, protobuf, one connection
per sandbox, distrust-the-Sentry server posture) but inverts the semantics from
"fire and forget" to "request and wait".
