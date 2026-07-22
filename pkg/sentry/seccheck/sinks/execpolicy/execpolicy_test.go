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

package execpolicy

import (
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	pb "gvisor.dev/gvisor/pkg/sentry/seccheck/points/points_go_proto"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/wire"
)

// --- In-process (no daemon) shape ---------------------------------------------

func TestInProcessExecve(t *testing.T) {
	for _, tc := range []struct {
		name     string
		info     *pb.ExecveInfo
		wantDeny bool
	}{
		{"empty argv allowed", &pb.ExecveInfo{BinaryPath: "/bin/true"}, false},
		{"benign allowed", &pb.ExecveInfo{BinaryPath: "/bin/sh", Argv: []string{"sh", "-c", "echo ALLOWED"}}, false},
		{
			// Primary acceptance case: marker in the single -c source argument.
			"shell -c marker denied",
			&pb.ExecveInfo{BinaryPath: "/bin/sh", Argv: []string{"sh", "-c", "echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER"}},
			true,
		},
		{"bare marker denied", &pb.ExecveInfo{BinaryPath: "/bin/echo", Argv: []string{"echo", "AGENTEXEC_TEST_DENY"}}, true},
		{"renamed shell denied", &pb.ExecveInfo{BinaryPath: "/tmp/not-bash", Argv: []string{"not-bash", "-c", "true && AGENTEXEC_TEST_DENY"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sink{} // no endpoint => in-process
			err := s.Execve(nil, seccheck.FieldSet{}, tc.info)
			if gotDeny := err != nil; gotDeny != tc.wantDeny {
				t.Fatalf("Execve() error = %v, wantDeny = %v", err, tc.wantDeny)
			}
			if tc.wantDeny && !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Errorf("Execve() error = %v, want EACCES", err)
			}
		})
	}
}

func TestInProcessContainerStart(t *testing.T) {
	s := &sink{} // in-process
	if err := s.ContainerStart(nil, seccheck.FieldSet{}, &pb.Start{Args: []string{"sh", "-c", "echo ok"}}); err != nil {
		t.Errorf("benign container start denied: %v", err)
	}
	err := s.ContainerStart(nil, seccheck.FieldSet{}, &pb.Start{Args: []string{"sh", "-c", "echo AGENTEXEC_TEST_DENY"}})
	if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("marker container start: got %v, want EACCES", err)
	}
}

func TestRegistered(t *testing.T) {
	if _, ok := seccheck.Sinks[name]; !ok {
		t.Errorf("sink %q not registered", name)
	}
}

func TestDisabledModeAllows(t *testing.T) {
	s := &sink{cfg: config{mode: modeDisabled}}
	if err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"echo", "AGENTEXEC_TEST_DENY"}}); err != nil {
		t.Errorf("disabled mode denied: %v", err)
	}
}

// --- Sanitization -------------------------------------------------------------

func TestEnvRedaction(t *testing.T) {
	info := &pb.ExecveInfo{
		BinaryPath: "/bin/sh",
		Argv:       []string{"sh", "-c", "true"},
		Env:        []string{"SECRET=hunter2", "PATH=/bin"},
	}
	if req := (&sink{cfg: config{includeEnv: false}}).execveRequest(info); len(req.GetEnv()) != 0 {
		t.Errorf("include_env=false leaked env: %v", req.GetEnv())
	}
	if req := (&sink{cfg: config{includeEnv: true}}).execveRequest(info); len(req.GetEnv()) != 2 {
		t.Errorf("include_env=true dropped env: %v", req.GetEnv())
	}
}

func TestRequestIDsAreNonzeroAndUnique(t *testing.T) {
	s := &sink{}
	seen := map[uint64]bool{}
	for i := 0; i < 100; i++ {
		id := s.newRequestID()
		if id == 0 {
			t.Fatal("request ID was zero")
		}
		if seen[id] {
			t.Fatalf("duplicate request ID %d", id)
		}
		seen[id] = true
	}
}

// --- Protocol shape (fake daemon over socketpair) -----------------------------

// newTestSink returns a sink connected to a peer fd via a SOCK_SEQPACKET
// socketpair. The caller drives the peer fd as a fake daemon.
func newTestSink(t *testing.T, cfg config) (*sink, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	sinkFD, peerFD := fds[0], fds[1]
	if cfg.maxRequestBytes == 0 {
		cfg.maxRequestBytes = wire.DefaultMaxMessageBytes
	}
	if cfg.timeout == 0 {
		cfg.timeout = 5 * time.Second
	}
	if err := setRecvTimeout(sinkFD, cfg.timeout); err != nil {
		t.Fatalf("setRecvTimeout: %v", err)
	}
	s := &sink{cfg: cfg, endpoint: fd.New(sinkFD)}
	t.Cleanup(func() {
		s.Stop()
		unix.Close(peerFD)
	})
	return s, peerFD
}

// serveOnce reads one request from peerFD and replies with resp built by fn. If
// fn returns nil, no reply is sent (simulating a hang/disconnect scenario).
func serveOnce(t *testing.T, peerFD int, fn func(*ppb.ExecRequest) *ppb.ExecResponse) {
	req := &ppb.ExecRequest{}
	if err := wire.ReadMessage(peerFD, req, wire.DefaultMaxMessageBytes); err != nil {
		t.Logf("serveOnce read: %v", err)
		return
	}
	resp := fn(req)
	if resp == nil {
		return
	}
	if err := wire.WriteMessage(peerFD, resp, wire.DefaultMaxMessageBytes); err != nil {
		t.Logf("serveOnce write: %v", err)
	}
}

func allowResp(req *ppb.ExecRequest) *ppb.ExecResponse {
	return &ppb.ExecResponse{RequestId: req.GetRequestId(), Decision: ppb.Decision_DECISION_ALLOW}
}

func TestProtocolAllow(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeEnforce})
	go serveOnce(t, peer, allowResp)
	if err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"echo", "hi"}}); err != nil {
		t.Errorf("allow returned error: %v", err)
	}
}

func TestProtocolDeny(t *testing.T) {
	for _, tc := range []struct {
		name  string
		errno int32
		want  *errors.Error
	}{
		{"EACCES", int32(unix.EACCES), linuxerr.EACCES},
		{"EPERM", int32(unix.EPERM), linuxerr.EPERM},
		{"ETIMEDOUT", int32(unix.ETIMEDOUT), linuxerr.ETIMEDOUT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, peer := newTestSink(t, config{mode: modeEnforce})
			go serveOnce(t, peer, func(req *ppb.ExecRequest) *ppb.ExecResponse {
				return &ppb.ExecResponse{RequestId: req.GetRequestId(), Decision: ppb.Decision_DECISION_DENY, LinuxErrno: tc.errno}
			})
			err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"rm", "-rf", "/"}})
			if !linuxerr.Equals(tc.want, err) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestProtocolInvalidResponsesEnforceDeny(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func(*ppb.ExecRequest) *ppb.ExecResponse
	}{
		{"disallowed errno", func(r *ppb.ExecRequest) *ppb.ExecResponse {
			return &ppb.ExecResponse{RequestId: r.GetRequestId(), Decision: ppb.Decision_DECISION_DENY, LinuxErrno: int32(unix.EINVAL)}
		}},
		{"unknown decision", func(r *ppb.ExecRequest) *ppb.ExecResponse {
			return &ppb.ExecResponse{RequestId: r.GetRequestId(), Decision: ppb.Decision_DECISION_UNSPECIFIED}
		}},
		{"wrong request id", func(r *ppb.ExecRequest) *ppb.ExecResponse {
			return &ppb.ExecResponse{RequestId: r.GetRequestId() + 999, Decision: ppb.Decision_DECISION_ALLOW}
		}},
		{"allow with errno", func(r *ppb.ExecRequest) *ppb.ExecResponse {
			return &ppb.ExecResponse{RequestId: r.GetRequestId(), Decision: ppb.Decision_DECISION_ALLOW, LinuxErrno: int32(unix.EACCES)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, peer := newTestSink(t, config{mode: modeEnforce})
			go serveOnce(t, peer, tc.fn)
			err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"x"}})
			if !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Errorf("enforce mode: got %v, want EACCES", err)
			}
		})
	}
}

func TestAuditModeFailsOpen(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeAudit})
	// Reply with a wrong request id: a transaction failure that enforce would
	// deny but audit must allow.
	go serveOnce(t, peer, func(r *ppb.ExecRequest) *ppb.ExecResponse {
		return &ppb.ExecResponse{RequestId: r.GetRequestId() + 1, Decision: ppb.Decision_DECISION_ALLOW}
	})
	if err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"x"}}); err != nil {
		t.Errorf("audit mode denied on failure: %v", err)
	}
}

func TestTimeoutEnforceDeny(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeEnforce, timeout: 100 * time.Millisecond})
	// Daemon reads the request but never replies; the sink's SO_RCVTIMEO fires.
	go serveOnce(t, peer, func(*ppb.ExecRequest) *ppb.ExecResponse { return nil })
	start := time.Now()
	err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"x"}})
	if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("got %v, want EACCES on timeout", err)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("returned too early (%v), timeout not honored", elapsed)
	}
}

func TestDisconnectEnforceDeny(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeEnforce})
	// Close the peer without replying: the sink's read sees EOF.
	unix.Close(peer)
	err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"x"}})
	if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("got %v, want EACCES on disconnect", err)
	}
}

func TestStopUnblocksAndFailsClosed(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeEnforce, timeout: 10 * time.Second})
	_ = peer
	// A request issued after Stop must fail fast rather than block.
	s.Stop()
	err := s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"x"}})
	if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("got %v, want EACCES after Stop", err)
	}
}

func TestConcurrentTransactionsSerialize(t *testing.T) {
	s, peer := newTestSink(t, config{mode: modeEnforce, timeout: 10 * time.Second})
	const n = 50
	// Fake daemon: echo the request id back on each transaction. Because the
	// sink serializes, requests arrive one at a time and ids must match.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < n; i++ {
			serveOnce(t, peer, allowResp)
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Execve(nil, seccheck.FieldSet{}, &pb.ExecveInfo{Argv: []string{"echo"}})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent transaction failed: %v", err)
		}
	}
	<-done
}
