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

// Binary execpolicy is a synchronous exec-approval daemon for gVisor's
// execpolicy sink. It listens on an AF_UNIX SOCK_SEQPACKET socket, evaluates a
// deterministic policy (deny the test marker and a small command denylist,
// recognizing embedded shell programs), and returns one decision per request.
//
// Usage:
//
//	execpolicy --endpoint /path/to/execpolicy.sock
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/server"
	"gvisor.dev/gvisor/examples/execpolicy/policy"
)

func main() {
	endpoint := flag.String("endpoint", "/tmp/execpolicy.sock", "AF_UNIX socket path to listen on")
	flag.Parse()

	engine := policy.NewEngine()
	srv := server.New(*endpoint, &loggingPolicy{engine: engine})
	if err := srv.Start(); err != nil {
		log.Fatalf("failed to start execpolicy server: %v", err)
	}
	log.Printf("execpolicy daemon listening on %s", *endpoint)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("shutting down")
	srv.Close()
}

// loggingPolicy wraps a policy and emits a structured JSON log line for each
// decision, matching the reporting shape in the project kickoff.
type loggingPolicy struct {
	engine *policy.Engine
}

func (p *loggingPolicy) Evaluate(req *ppb.ExecRequest) *ppb.ExecResponse {
	resp := p.engine.Evaluate(req)

	inv := policy.Analyze(req.GetBinaryPath(), req.GetArgv())
	decision := "allow"
	errnoName := ""
	if resp.GetDecision() == ppb.Decision_DECISION_DENY {
		decision = "deny"
		errnoName = errnoString(resp.GetLinuxErrno())
	}
	rec := map[string]any{
		"requestId":     req.GetRequestId(),
		"kind":          kindString(req.GetKind()),
		"containerId":   req.GetContainerId(),
		"binaryPath":    req.GetBinaryPath(),
		"argv":          req.GetArgv(),
		"decision":      decision,
		"errno":         errnoName,
		"ruleId":        resp.GetRuleId(),
		"reason":        resp.GetReason(),
		"embeddedLang":  inv.Language.String(),
		"resolution":    inv.Resolution.String(),
		"shellProgram":  inv.Program,
	}
	if b, err := json.Marshal(rec); err == nil {
		log.Printf("%s", b)
	}
	return resp
}

func kindString(k ppb.RequestKind) string {
	switch k {
	case ppb.RequestKind_REQUEST_KIND_EXECVE:
		return "execve"
	case ppb.RequestKind_REQUEST_KIND_CONTAINER_START:
		return "container_start"
	default:
		return "unspecified"
	}
}

func errnoString(errno int32) string {
	switch errno {
	case int32(syscall.EACCES):
		return "EACCES"
	case int32(syscall.EPERM):
		return "EPERM"
	case int32(syscall.ETIMEDOUT):
		return "ETIMEDOUT"
	default:
		return "unknown"
	}
}
