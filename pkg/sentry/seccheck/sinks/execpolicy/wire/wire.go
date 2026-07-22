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

// Package wire defines the framing and shared constants for the synchronous
// execpolicy protocol.
//
// The transport is an AF_UNIX SOCK_SEQPACKET socket, which preserves message
// boundaries. Each protobuf message (Handshake, ExecRequest, ExecResponse) is
// sent as exactly one datagram, so no length prefix is required: the receiver
// reads one datagram and unmarshals it. A hard maximum size is enforced on
// every read to bound memory and to detect truncation.
package wire

import (
	"fmt"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

// CurrentVersion is the protocol version implemented by this package.
const CurrentVersion = 1

// Implementation identifies this codebase in the handshake. Advisory only.
const Implementation = "gvisor-execpolicy"

// DefaultMaxMessageBytes bounds a single datagram. It is deliberately generous
// enough for large argument vectors (the guest exec arg limit is ~2 MiB) but
// still finite so a peer cannot force an unbounded allocation.
const DefaultMaxMessageBytes = 4 * 1024 * 1024

// WriteMessage marshals msg and sends it as a single SEQPACKET datagram on fd.
// It fails without writing if the marshaled size exceeds max.
func WriteMessage(fd int, msg proto.Message, max int) error {
	buf, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling message: %w", err)
	}
	if len(buf) > max {
		return fmt.Errorf("message size %d exceeds maximum %d", len(buf), max)
	}
	for {
		n, err := unix.Write(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("writing message: %w", err)
		}
		if n != len(buf) {
			// SEQPACKET should deliver the whole datagram or fail; a short
			// write means the datagram was truncated to the socket's limit.
			return fmt.Errorf("short write: wrote %d of %d bytes", n, len(buf))
		}
		return nil
	}
}

// ReadMessage reads a single datagram from fd into a buffer of size max+1 and
// unmarshals it into msg. A datagram that fills the whole buffer is rejected as
// oversized/truncated rather than silently parsed.
func ReadMessage(fd int, msg proto.Message, max int) error {
	// Size the buffer one byte over the maximum so a legitimately maximum-sized
	// message still fits, but anything larger is detectable as a full buffer.
	buf := make([]byte, max+1)
	var n int
	for {
		var err error
		n, err = unix.Read(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading message: %w", err)
		}
		break
	}
	if n == 0 {
		return fmt.Errorf("peer closed connection")
	}
	if n > max {
		return fmt.Errorf("message size exceeds maximum %d", max)
	}
	if err := proto.Unmarshal(buf[:n], msg); err != nil {
		return fmt.Errorf("unmarshaling message: %w", err)
	}
	return nil
}
