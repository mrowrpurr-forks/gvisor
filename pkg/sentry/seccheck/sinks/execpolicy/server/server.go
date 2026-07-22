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

// Package server provides the daemon side of the synchronous execpolicy
// protocol: it listens on an AF_UNIX SOCK_SEQPACKET socket, performs the
// version handshake, and answers each ExecRequest with an ExecResponse produced
// by a pluggable Policy.
//
// The server treats every field from the Sentry as untrusted: it enforces a
// hard maximum message size and never blocks the accept loop on a single
// client. Each sandbox connects separately and is handled by its own goroutine,
// so one sandbox cannot corrupt another's stream or starve it.
package server

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/wire"
)

// Policy decides the verdict for a single request. Evaluate may block (e.g. to
// wait for human approval); while it blocks, later requests on the same
// connection wait, matching the Sentry's serialized transaction model.
//
// Implementations must be safe for concurrent use: different sandboxes are
// evaluated on different goroutines.
type Policy interface {
	Evaluate(req *ppb.ExecRequest) *ppb.ExecResponse
}

// Server is a synchronous policy server.
type Server struct {
	endpoint string
	policy   Policy
	maxBytes int

	mu        sync.Mutex
	listenFD  int
	shutdownR int
	shutdownW int
	closed    bool
	// conns tracks live connection fds so Close can shut them down.
	conns map[int]struct{}
	wg    sync.WaitGroup
}

// New creates a server that will listen on endpoint and delegate decisions to
// policy.
func New(endpoint string, policy Policy) *Server {
	return &Server{
		endpoint:  endpoint,
		policy:    policy,
		maxBytes:  wire.DefaultMaxMessageBytes,
		listenFD:  -1,
		shutdownR: -1,
		shutdownW: -1,
		conns:     make(map[int]struct{}),
	}
}

// Start creates the socket and begins accepting connections in the background.
func (s *Server) Start() error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_UNIX, SOCK_SEQPACKET, 0): %w", err)
	}
	// Best-effort removal of a stale socket file.
	_ = os.Remove(s.endpoint)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: s.endpoint}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind(%q): %w", s.endpoint, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		unix.Close(fd)
		return fmt.Errorf("listen: %w", err)
	}
	// Non-blocking accept plus a self-pipe lets Close reliably wake the accept
	// loop; closing a listening fd does not portably interrupt a blocked
	// accept().
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return fmt.Errorf("set nonblock: %w", err)
	}
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		unix.Close(fd)
		return fmt.Errorf("pipe2: %w", err)
	}

	s.mu.Lock()
	s.listenFD = fd
	s.shutdownR, s.shutdownW = p[0], p[1]
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop()
	log.Infof("execpolicy server listening on %q", s.endpoint)
	return nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	pfds := []unix.PollFd{
		{Fd: int32(s.listenFD), Events: unix.POLLIN},
		{Fd: int32(s.shutdownR), Events: unix.POLLIN},
	}
	for {
		pfds[0].Revents, pfds[1].Revents = 0, 0
		if _, err := unix.Poll(pfds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			log.Warningf("execpolicy poll: %v", err)
			return
		}
		if pfds[1].Revents != 0 {
			// Shutdown signaled.
			return
		}
		connFD, _, err := unix.Accept(s.listenFD)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if !closed {
				log.Warningf("execpolicy accept: %v", err)
			}
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			unix.Close(connFD)
			return
		}
		s.conns[connFD] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.handleConn(connFD)
	}
}

func (s *Server) handleConn(fd int) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, fd)
		s.mu.Unlock()
		unix.Close(fd)
	}()

	if err := s.handshake(fd); err != nil {
		log.Warningf("execpolicy handshake: %v", err)
		return
	}
	for {
		req := &ppb.ExecRequest{}
		if err := wire.ReadMessage(fd, req, s.maxBytes); err != nil {
			// Clean disconnect or protocol error; drop the connection.
			if !errors.Is(err, unix.EBADF) {
				log.Debugf("execpolicy connection closed: %v", err)
			}
			return
		}
		resp := s.policy.Evaluate(req)
		if resp == nil {
			resp = &ppb.ExecResponse{RequestId: req.GetRequestId(), Decision: ppb.Decision_DECISION_DENY, LinuxErrno: int32(unix.EACCES)}
		}
		// Force the response id to correlate with the request regardless of what
		// the policy returned.
		resp.RequestId = req.GetRequestId()
		if err := wire.WriteMessage(fd, resp, s.maxBytes); err != nil {
			log.Warningf("execpolicy write response: %v", err)
			return
		}
	}
}

func (s *Server) handshake(fd int) error {
	in := &ppb.Handshake{}
	if err := wire.ReadMessage(fd, in, s.maxBytes); err != nil {
		return fmt.Errorf("reading handshake: %w", err)
	}
	if in.GetVersion() != wire.CurrentVersion {
		return fmt.Errorf("unsupported client version %d (want %d)", in.GetVersion(), wire.CurrentVersion)
	}
	out := &ppb.Handshake{Version: wire.CurrentVersion, Implementation: wire.Implementation}
	if err := wire.WriteMessage(fd, out, s.maxBytes); err != nil {
		return fmt.Errorf("writing handshake: %w", err)
	}
	return nil
}

// Close stops the server and removes the socket file. It waits for in-flight
// connections to finish.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	// Wake the accept loop via the self-pipe.
	if s.shutdownW >= 0 {
		_, _ = unix.Write(s.shutdownW, []byte{0})
	}
	// Shut down (not close) each live connection so its blocked read returns;
	// handleConn's deferred close does the actual fd close, avoiding a
	// double-close on a possibly-reused fd number.
	for fd := range s.conns {
		_ = unix.Shutdown(fd, unix.SHUT_RDWR)
	}
	s.mu.Unlock()

	s.wg.Wait()

	s.mu.Lock()
	if s.listenFD >= 0 {
		unix.Close(s.listenFD)
		s.listenFD = -1
	}
	if s.shutdownR >= 0 {
		unix.Close(s.shutdownR)
		s.shutdownR = -1
	}
	if s.shutdownW >= 0 {
		unix.Close(s.shutdownW)
		s.shutdownW = -1
	}
	s.mu.Unlock()
	_ = os.Remove(s.endpoint)
}
