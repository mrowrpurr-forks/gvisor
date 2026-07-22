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

package server

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/wire"
)

// stubPolicy denies any request whose argv contains "DENYME".
type stubPolicy struct{}

func (stubPolicy) Evaluate(req *ppb.ExecRequest) *ppb.ExecResponse {
	for _, a := range req.GetArgv() {
		if a == "DENYME" {
			return &ppb.ExecResponse{Decision: ppb.Decision_DECISION_DENY, LinuxErrno: int32(unix.EACCES), RuleId: "stub"}
		}
	}
	return &ppb.ExecResponse{Decision: ppb.Decision_DECISION_ALLOW}
}

// dialAndHandshake connects a raw client to the server and performs the
// handshake, returning the connected fd.
func dialAndHandshake(t *testing.T, endpoint string) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: endpoint}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := wire.WriteMessage(fd, &ppb.Handshake{Version: wire.CurrentVersion}, wire.DefaultMaxMessageBytes); err != nil {
		t.Fatalf("send handshake: %v", err)
	}
	hs := &ppb.Handshake{}
	if err := wire.ReadMessage(fd, hs, wire.DefaultMaxMessageBytes); err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	if hs.GetVersion() != wire.CurrentVersion {
		t.Fatalf("handshake version = %d", hs.GetVersion())
	}
	return fd
}

func startServer(t *testing.T) *Server {
	t.Helper()
	endpoint := filepath.Join(t.TempDir(), "s.sock")
	s := New(endpoint, stubPolicy{})
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func transact(t *testing.T, fd int, req *ppb.ExecRequest) *ppb.ExecResponse {
	t.Helper()
	if err := wire.WriteMessage(fd, req, wire.DefaultMaxMessageBytes); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp := &ppb.ExecResponse{}
	if err := wire.ReadMessage(fd, resp, wire.DefaultMaxMessageBytes); err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

func TestServerAllowDeny(t *testing.T) {
	s := startServer(t)
	fd := dialAndHandshake(t, s.endpoint)

	allow := transact(t, fd, &ppb.ExecRequest{RequestId: 1, Argv: []string{"echo", "hi"}})
	if allow.GetDecision() != ppb.Decision_DECISION_ALLOW || allow.GetRequestId() != 1 {
		t.Errorf("allow: got %+v", allow)
	}

	deny := transact(t, fd, &ppb.ExecRequest{RequestId: 2, Argv: []string{"sh", "DENYME"}})
	if deny.GetDecision() != ppb.Decision_DECISION_DENY || deny.GetRequestId() != 2 || deny.GetLinuxErrno() != int32(unix.EACCES) {
		t.Errorf("deny: got %+v", deny)
	}
}

func TestServerCorrelatesRequestID(t *testing.T) {
	s := startServer(t)
	fd := dialAndHandshake(t, s.endpoint)
	for id := uint64(100); id < 110; id++ {
		resp := transact(t, fd, &ppb.ExecRequest{RequestId: id, Argv: []string{"echo"}})
		if resp.GetRequestId() != id {
			t.Errorf("request %d got response id %d", id, resp.GetRequestId())
		}
	}
}
