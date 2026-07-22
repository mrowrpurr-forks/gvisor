// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package execpolicy defines a seccheck.Sink that synchronously approves or
// denies guest process execution.
//
// Unlike the remote sink, which serializes points asynchronously and drops
// them under backpressure, this sink runs on the exec path and its Execve
// method's return value decides whether the exec proceeds. Returning a non-nil
// error from Execve causes gVisor to abort the pending execve(2)/execveat(2)
// before the new task image is committed, and to return that error's errno to
// the calling guest process (see pkg/sentry/kernel/task_exec.go).
//
// The sink has two operating shapes:
//
//   - In-process (no donated endpoint): a hardcoded decision used for
//     Milestone 1 and for tests. Any exec whose arg vector contains the marker
//     AGENTEXEC_TEST_DENY is denied with EACCES.
//
//   - External daemon (donated endpoint): the decision is delegated to an
//     external policy daemon over an AF_UNIX SOCK_SEQPACKET socket. The sink
//     sends a sanitized ExecRequest and blocks until it receives the matching
//     ExecResponse, then applies the verdict.
//
// The Sentry contains no policy logic beyond field sanitization and verdict
// application: recognizing shells, parsing programs, and evaluating rules are
// the daemon's job.
package execpolicy

import (
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	pb "gvisor.dev/gvisor/pkg/sentry/seccheck/points/points_go_proto"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/wire"
	"gvisor.dev/gvisor/pkg/sync"
)

const name = "execpolicy"

// denyMarker is the argument substring that triggers a hardcoded denial in the
// in-process (no-daemon) shape. It is an unmistakable token so integration
// tests can assert denial without a policy daemon.
const denyMarker = "AGENTEXEC_TEST_DENY"

// mode selects how failures (timeout, disconnect, malformed response) are
// resolved.
type mode int

const (
	// modeEnforce fails closed: any inability to obtain a valid ALLOW denies the
	// exec.
	modeEnforce mode = iota
	// modeAudit fails open: failures are logged and the exec is allowed.
	modeAudit
	// modeDisabled makes the sink a no-op that always allows.
	modeDisabled
)

func parseMode(s string) (mode, error) {
	switch s {
	case "", "enforce":
		return modeEnforce, nil
	case "audit":
		return modeAudit, nil
	case "disabled":
		return modeDisabled, nil
	default:
		return modeEnforce, fmt.Errorf("unknown mode %q", s)
	}
}

func init() {
	seccheck.RegisterSink(seccheck.SinkDesc{
		Name:  name,
		Setup: setupSink,
		New:   newSink,
	})
}

// config holds the parsed sink configuration.
type config struct {
	endpoint            string
	mode                mode
	timeout             time.Duration
	connectTimeout      time.Duration
	includeEnv          bool
	includeBinarySHA256 bool
	maxRequestBytes     int
	maxReasonBytes      int
}

func parseConfig(raw map[string]any) (config, error) {
	c := config{
		mode:            modeEnforce,
		timeout:         5 * time.Minute,
		connectTimeout:  10 * time.Second,
		maxRequestBytes: wire.DefaultMaxMessageBytes,
		maxReasonBytes:  4096,
	}
	if v, ok := raw["endpoint"]; ok {
		s, ok := v.(string)
		if !ok {
			return c, fmt.Errorf("endpoint %v is not a string", v)
		}
		c.endpoint = s
	}
	if v, ok := raw["mode"]; ok {
		s, ok := v.(string)
		if !ok {
			return c, fmt.Errorf("mode %v is not a string", v)
		}
		m, err := parseMode(s)
		if err != nil {
			return c, err
		}
		c.mode = m
	}
	for key, dst := range map[string]*time.Duration{
		"timeout":         &c.timeout,
		"connect_timeout": &c.connectTimeout,
	} {
		if v, ok := raw[key]; ok {
			s, ok := v.(string)
			if !ok {
				return c, fmt.Errorf("%s %v is not a string", key, v)
			}
			d, err := time.ParseDuration(s)
			if err != nil {
				return c, fmt.Errorf("%s: %w", key, err)
			}
			*dst = d
		}
	}
	for key, dst := range map[string]*bool{
		"include_env":           &c.includeEnv,
		"include_binary_sha256": &c.includeBinarySHA256,
	} {
		if v, ok := raw[key]; ok {
			b, ok := v.(bool)
			if !ok {
				return c, fmt.Errorf("%s %v is not a bool", key, v)
			}
			*dst = b
		}
	}
	for key, dst := range map[string]*int{
		"max_request_bytes": &c.maxRequestBytes,
		"max_reason_bytes":  &c.maxReasonBytes,
	} {
		if v, ok := raw[key]; ok {
			// JSON numbers decode to float64.
			f, ok := v.(float64)
			if !ok {
				return c, fmt.Errorf("%s %v is not a number", key, v)
			}
			*dst = int(f)
		}
	}
	return c, nil
}

// sink is the execpolicy seccheck sink.
type sink struct {
	seccheck.SinkDefaults

	cfg config

	// mu serializes the send/receive transaction. This is the "serialized MVP"
	// concurrency model: one outstanding request at a time per sandbox. A slow
	// (e.g. human) approval blocks later exec requests in the same sandbox.
	mu sync.Mutex
	// endpoint is set once at construction and never reassigned; only its fd is
	// closed (under mu, gated by closed). Reads of the pointer are therefore
	// safe without the lock, so it is not checklocks-guarded.
	endpoint *fd.FD
	// +checklocks:mu
	closed bool

	nextID atomicbitops.Uint64
}

var _ seccheck.Sink = (*sink)(nil)

// setupSink runs outside the sandbox. It connects to the policy daemon and
// returns the connected socket, which runsc donates to the Sentry.
func setupSink(raw map[string]any) (*os.File, error) {
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	if cfg.mode == modeDisabled || cfg.endpoint == "" {
		// Nothing to connect: the sink will run in-process (or as a no-op).
		return nil, nil
	}
	return connect(cfg)
}

// newSink creates the sink. endpoint is the donated connection from setupSink,
// or nil when running in-process.
func newSink(raw map[string]any, endpoint *fd.FD) (seccheck.Sink, error) {
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	s := &sink{cfg: cfg, endpoint: endpoint}
	if endpoint != nil {
		// Apply the receive timeout so a blocking read cannot hang forever.
		if err := setRecvTimeout(endpoint.FD(), cfg.timeout); err != nil {
			return nil, fmt.Errorf("setting receive timeout: %w", err)
		}
		log.Debugf("execpolicy sink connected, endpoint FD: %d, mode=%v", endpoint.FD(), cfg.mode)
	} else {
		log.Debugf("execpolicy sink created in-process (marker=%q, mode=%v)", denyMarker, cfg.mode)
	}
	return s, nil
}

// Name implements seccheck.Sink.Name.
func (*sink) Name() string {
	return name
}

// Stop implements seccheck.Sink.Stop. It closes the endpoint and marks the sink
// closed so in-flight and future requests fail fast instead of blocking.
func (s *sink) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.endpoint != nil {
		// Closing the fd unblocks any read in progress on it.
		s.endpoint.Close()
	}
}

// Execve implements seccheck.Sink.Execve.
func (s *sink) Execve(_ context.Context, _ seccheck.FieldSet, info *pb.ExecveInfo) error {
	req := s.execveRequest(info)
	return s.decide(req, info.GetBinaryPath(), info.GetArgv())
}

// ContainerStart implements seccheck.Sink.ContainerStart. It subjects the
// initial OCI container process to the same policy, so an entrypoint like
// `/bin/sh -c ...` cannot bypass exec approval.
func (s *sink) ContainerStart(_ context.Context, _ seccheck.FieldSet, info *pb.Start) error {
	req := s.containerStartRequest(info)
	return s.decide(req, "", info.GetArgs())
}

// decide runs the policy for req and returns the error (if any) to fail the
// operation with. binaryPath and argv are used only for logging.
func (s *sink) decide(req *ppb.ExecRequest, binaryPath string, argv []string) error {
	if s.cfg.mode == modeDisabled {
		return nil
	}

	// In-process shape: no daemon, hardcoded marker decision.
	if s.endpoint == nil {
		if inProcessDeny(argv) {
			log.Infof("execpolicy: DENY binary=%q argv=%v errno=EACCES rule=test-marker", binaryPath, argv)
			return linuxerr.EACCES
		}
		log.Debugf("execpolicy: ALLOW binary=%q argv=%v", binaryPath, argv)
		return nil
	}

	resp, err := s.transact(req)
	if err != nil {
		return s.failMode(fmt.Sprintf("transaction failed: %v", err), binaryPath, argv)
	}
	return s.applyDecision(resp, req.GetRequestId(), binaryPath, argv)
}

// transact sends req and reads the matching response under the serialization
// mutex.
func (s *sink) transact(req *ppb.ExecRequest) (*ppb.ExecResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.endpoint == nil {
		return nil, fmt.Errorf("sink is closed")
	}
	fd := s.endpoint.FD()
	if err := wire.WriteMessage(fd, req, s.cfg.maxRequestBytes); err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	resp := &ppb.ExecResponse{}
	if err := wire.ReadMessage(fd, resp, s.cfg.maxRequestBytes); err != nil {
		return nil, fmt.Errorf("recv: %w", err)
	}
	return resp, nil
}

// applyDecision validates resp against the request and maps it to an error.
func (s *sink) applyDecision(resp *ppb.ExecResponse, reqID uint64, binaryPath string, argv []string) error {
	if resp.GetRequestId() != reqID {
		return s.failMode(fmt.Sprintf("response request_id %d does not match request %d", resp.GetRequestId(), reqID), binaryPath, argv)
	}
	switch resp.GetDecision() {
	case ppb.Decision_DECISION_ALLOW:
		if resp.GetLinuxErrno() != 0 {
			return s.failMode(fmt.Sprintf("ALLOW with nonzero errno %d", resp.GetLinuxErrno()), binaryPath, argv)
		}
		log.Debugf("execpolicy: ALLOW binary=%q argv=%v rule=%q", binaryPath, argv, truncate(resp.GetRuleId(), s.cfg.maxReasonBytes))
		return nil
	case ppb.Decision_DECISION_DENY:
		lerr := errnoToLinux(resp.GetLinuxErrno())
		if lerr == nil {
			return s.failMode(fmt.Sprintf("DENY with disallowed errno %d", resp.GetLinuxErrno()), binaryPath, argv)
		}
		log.Infof("execpolicy: DENY binary=%q argv=%v errno=%d rule=%q reason=%q",
			binaryPath, argv, resp.GetLinuxErrno(),
			truncate(resp.GetRuleId(), s.cfg.maxReasonBytes), truncate(resp.GetReason(), s.cfg.maxReasonBytes))
		return lerr
	default:
		return s.failMode(fmt.Sprintf("unknown decision %v", resp.GetDecision()), binaryPath, argv)
	}
}

// failMode resolves a failure according to the configured mode.
func (s *sink) failMode(reason, binaryPath string, argv []string) error {
	switch s.cfg.mode {
	case modeAudit:
		log.Warningf("execpolicy: ALLOW (audit) binary=%q argv=%v reason=%q", binaryPath, argv, reason)
		return nil
	default: // modeEnforce
		log.Warningf("execpolicy: DENY (enforce) binary=%q argv=%v reason=%q", binaryPath, argv, reason)
		return linuxerr.EACCES
	}
}

// inProcessDeny reports whether argv contains the deny marker anywhere.
func inProcessDeny(argv []string) bool {
	for _, arg := range argv {
		if strings.Contains(arg, denyMarker) {
			return true
		}
	}
	return false
}

// execveRequest builds a sanitized request from an ExecveInfo.
func (s *sink) execveRequest(info *pb.ExecveInfo) *ppb.ExecRequest {
	req := &ppb.ExecRequest{
		RequestId:    s.newRequestID(),
		Kind:         ppb.RequestKind_REQUEST_KIND_EXECVE,
		BinaryPath:   info.GetBinaryPath(),
		Argv:         info.GetArgv(),
		BinaryMode:   info.GetBinaryMode(),
		BinaryUid:    info.GetBinaryUid(),
		BinaryGid:    info.GetBinaryGid(),
		BinaryIno:    info.GetBinaryIno(),
	}
	if s.cfg.includeEnv {
		req.Env = info.GetEnv()
	}
	if s.cfg.includeBinarySHA256 {
		req.BinarySha256 = info.GetBinarySha256()
	}
	fillContext(req, info.GetContextData())
	return req
}

// containerStartRequest builds a sanitized request from a container Start.
func (s *sink) containerStartRequest(info *pb.Start) *ppb.ExecRequest {
	req := &ppb.ExecRequest{
		RequestId: s.newRequestID(),
		Kind:      ppb.RequestKind_REQUEST_KIND_CONTAINER_START,
		Argv:      info.GetArgs(),
	}
	if s.cfg.includeEnv {
		req.Env = info.GetEnv()
	}
	fillContext(req, info.GetContextData())
	// container Start carries its own id/cwd in addition to context data.
	if req.ContainerId == "" {
		req.ContainerId = info.GetId()
	}
	if req.Cwd == "" {
		req.Cwd = info.GetCwd()
	}
	return req
}

// fillContext copies the sanitized context fields (never env) into req.
func fillContext(req *ppb.ExecRequest, ctx *pb.ContextData) {
	if ctx == nil {
		return
	}
	req.ContainerId = ctx.GetContainerId()
	req.ThreadId = ctx.GetThreadId()
	req.ThreadGroupId = ctx.GetThreadGroupId()
	req.ParentThreadGroupId = ctx.GetParentThreadGroupId()
	req.Cwd = ctx.GetCwd()
	req.ProcessName = ctx.GetProcessName()
	req.IsExecSession = ctx.GetIsExecSession()
	if c := ctx.GetCredentials(); c != nil {
		req.Credentials = &ppb.Credentials{
			RealUid:      c.GetRealUid(),
			EffectiveUid: c.GetEffectiveUid(),
			RealGid:      c.GetRealGid(),
			EffectiveGid: c.GetEffectiveGid(),
		}
	}
}

func (s *sink) newRequestID() uint64 {
	// request IDs must be nonzero; Add returns the post-increment value, so the
	// first ID is 1.
	return s.nextID.Add(1)
}

// errnoToLinux maps an allowlisted errno to the corresponding gVisor error, or
// returns nil if the errno is not permitted.
func errnoToLinux(errno int32) *errors.Error {
	switch errno {
	case int32(unix.EACCES):
		return linuxerr.EACCES
	case int32(unix.EPERM):
		return linuxerr.EPERM
	case int32(unix.ETIMEDOUT):
		return linuxerr.ETIMEDOUT
	default:
		return nil
	}
}

func truncate(s string, max int) string {
	if max > 0 && len(s) > max {
		return s[:max]
	}
	return s
}
