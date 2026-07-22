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

package wire

import (
	"testing"

	"golang.org/x/sys/unix"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
)

func pair(t *testing.T) (int, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() {
		unix.Close(fds[0])
		unix.Close(fds[1])
	})
	return fds[0], fds[1]
}

func TestRoundTrip(t *testing.T) {
	a, b := pair(t)
	out := &ppb.ExecRequest{RequestId: 7, BinaryPath: "/bin/sh", Argv: []string{"sh", "-c", "echo hi"}}
	if err := WriteMessage(a, out, DefaultMaxMessageBytes); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	in := &ppb.ExecRequest{}
	if err := ReadMessage(b, in, DefaultMaxMessageBytes); err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if in.GetRequestId() != 7 || in.GetBinaryPath() != "/bin/sh" || len(in.GetArgv()) != 3 {
		t.Errorf("round trip mismatch: %+v", in)
	}
}

func TestWriteRejectsOversize(t *testing.T) {
	a, _ := pair(t)
	big := make([]byte, 100)
	out := &ppb.ExecRequest{BinaryPath: string(big)}
	if err := WriteMessage(a, out, 10); err == nil {
		t.Error("expected oversize write to fail")
	}
}

func TestReadRejectsOversize(t *testing.T) {
	a, b := pair(t)
	out := &ppb.ExecRequest{Argv: []string{"0123456789abcdef"}}
	if err := WriteMessage(a, out, DefaultMaxMessageBytes); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	in := &ppb.ExecRequest{}
	// A max smaller than the datagram must be rejected, not silently parsed.
	if err := ReadMessage(b, in, 4); err == nil {
		t.Error("expected oversize read to fail")
	}
}

func TestReadDetectsClose(t *testing.T) {
	a, b := pair(t)
	unix.Close(a)
	in := &ppb.ExecRequest{}
	if err := ReadMessage(b, in, DefaultMaxMessageBytes); err == nil {
		t.Error("expected error when peer closed")
	}
}
