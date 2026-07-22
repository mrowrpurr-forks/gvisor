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
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/wire"
)

// connect dials the policy daemon, performs the version handshake, and returns
// the connected socket as an *os.File suitable for donation to the sandbox.
//
// It runs outside the sandbox (from SinkDesc.Setup), so it is free to open a
// host socket. The returned file is a blocking SOCK_SEQPACKET socket.
func connect(cfg config) (*os.File, error) {
	log.Debugf("execpolicy connecting to %q", cfg.endpoint)
	sock, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_UNIX, SOCK_SEQPACKET, 0): %w", err)
	}
	f := os.NewFile(uintptr(sock), cfg.endpoint)
	cu := cleanup.Make(func() { _ = f.Close() })
	defer cu.Clean()

	if err := connectWithTimeout(sock, cfg.endpoint, cfg.connectTimeout); err != nil {
		return nil, err
	}

	// Bound the handshake read by the connect timeout so a silent daemon cannot
	// wedge startup.
	if err := setRecvTimeout(sock, cfg.connectTimeout); err != nil {
		return nil, fmt.Errorf("setting handshake timeout: %w", err)
	}
	if err := handshake(sock, cfg.maxRequestBytes); err != nil {
		return nil, err
	}
	cu.Release()
	return f, nil
}

// connectWithTimeout performs a non-blocking connect bounded by timeout, then
// restores the socket to blocking mode.
func connectWithTimeout(fd int, path string, timeout time.Duration) error {
	if err := unix.SetNonblock(fd, true); err != nil {
		return fmt.Errorf("set nonblock: %w", err)
	}
	addr := &unix.SockaddrUnix{Name: path}
	err := unix.Connect(fd, addr)
	if err != nil && err != unix.EINPROGRESS {
		return fmt.Errorf("connect(%q): %w", path, err)
	}
	if err == unix.EINPROGRESS {
		if werr := waitWritable(fd, timeout); werr != nil {
			return fmt.Errorf("connect(%q): %w", path, werr)
		}
		// Check the deferred connect result.
		if soErr, gerr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); gerr != nil {
			return fmt.Errorf("getsockopt(SO_ERROR): %w", gerr)
		} else if soErr != 0 {
			return fmt.Errorf("connect(%q): %w", path, unix.Errno(soErr))
		}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return fmt.Errorf("clear nonblock: %w", err)
	}
	return nil
}

// waitWritable blocks until fd is writable or timeout elapses.
func waitWritable(fd int, timeout time.Duration) error {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	ms := int(timeout.Milliseconds())
	if ms <= 0 {
		ms = -1 // block indefinitely if no timeout configured
	}
	for {
		n, err := unix.Poll(pfd, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return unix.ETIMEDOUT
		}
		return nil
	}
}

// handshake exchanges protocol versions with the daemon.
func handshake(fd int, max int) error {
	out := &ppb.Handshake{Version: wire.CurrentVersion, Implementation: wire.Implementation}
	if err := wire.WriteMessage(fd, out, max); err != nil {
		return fmt.Errorf("sending handshake: %w", err)
	}
	in := &ppb.Handshake{}
	if err := wire.ReadMessage(fd, in, max); err != nil {
		return fmt.Errorf("reading handshake: %w", err)
	}
	if in.GetVersion() != wire.CurrentVersion {
		return fmt.Errorf("unsupported daemon protocol version %d (want %d)", in.GetVersion(), wire.CurrentVersion)
	}
	log.Debugf("execpolicy handshake ok, daemon impl=%q version=%d", in.GetImplementation(), in.GetVersion())
	return nil
}

// setRecvTimeout applies SO_RCVTIMEO so blocking reads on fd return EAGAIN once
// the timeout elapses. A non-positive timeout disables the deadline.
func setRecvTimeout(fd int, timeout time.Duration) error {
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	if timeout <= 0 {
		tv = unix.Timeval{}
	}
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}
