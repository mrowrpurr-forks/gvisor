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

package policy

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
	ppb "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/execpolicy/protocol_go_proto"
)

// TestMarker is the token that the acceptance tests use to force a denial. Any
// request that carries it anywhere is denied.
const TestMarker = "AGENTEXEC_TEST_DENY"

// defaultDeniedCommands is the deterministic denylist. A shell program (or a
// direct exec) whose leading command matches any of these is denied.
var defaultDeniedCommands = map[string]bool{
	"rm":     true,
	"curl":   true,
	"wget":   true,
	"sudo":   true,
	"mount":  true,
	"nsenter": true,
	"docker": true,
	"podman": true,
}

// Engine is a deterministic execpolicy that denies the test marker and a small
// denylist of commands, recognizing embedded shell programs so that a denied
// command anywhere in a compound program denies the whole exec.
//
// It implements server.Policy.
type Engine struct {
	denied map[string]bool
	marker string
}

// NewEngine returns an Engine with the default denylist.
func NewEngine() *Engine {
	return &Engine{denied: defaultDeniedCommands, marker: TestMarker}
}

// Evaluate implements server.Policy.
func (e *Engine) Evaluate(req *ppb.ExecRequest) *ppb.ExecResponse {
	allow := func() *ppb.ExecResponse {
		return &ppb.ExecResponse{RequestId: req.GetRequestId(), Decision: ppb.Decision_DECISION_ALLOW, RuleId: "default-allow"}
	}
	deny := func(rule, reason string) *ppb.ExecResponse {
		return &ppb.ExecResponse{
			RequestId: req.GetRequestId(),
			Decision:  ppb.Decision_DECISION_DENY,
			LinuxErrno: int32(unix.EACCES),
			RuleId:    rule,
			Reason:    reason,
		}
	}

	// Rule 1: the test marker anywhere in argv denies unconditionally.
	for _, a := range req.GetArgv() {
		if strings.Contains(a, e.marker) {
			return deny("test-marker", "argument contains "+e.marker)
		}
	}

	inv := Analyze(req.GetBinaryPath(), req.GetArgv())

	// Rule 2: if this is a shell -c invocation, evaluate the embedded program as
	// one unit. A denied command anywhere in the compound program denies the
	// shell exec, so nothing in it runs.
	if inv.HasProgram {
		if strings.Contains(inv.Program, e.marker) {
			return deny("test-marker", "embedded program contains "+e.marker)
		}
		for _, cmd := range Commands(inv.Program) {
			if e.denied[cmd] {
				return deny("denied-command", fmt.Sprintf("embedded %s program runs denied command %q", inv.Language, cmd))
			}
		}
		// git subcommand special cases.
		if rule, reason, blocked := deniedGit(inv.Program); blocked {
			return deny(rule, reason)
		}
	}

	// Rule 3: a direct exec of a denied command (no shell) is also denied.
	if len(req.GetArgv()) > 0 {
		cmd := baseName(req.GetArgv()[0])
		if e.denied[cmd] {
			return deny("denied-command", fmt.Sprintf("direct exec of denied command %q", cmd))
		}
	}

	return allow()
}

// deniedGit blocks specific dangerous git subcommands within a program.
func deniedGit(program string) (rule, reason string, blocked bool) {
	// Coarse match on the normalized program text.
	norm := strings.Join(strings.Fields(program), " ")
	for _, bad := range []string{"git push", "git reset --hard"} {
		if strings.Contains(norm, bad) {
			return "denied-git", "program contains " + bad, true
		}
	}
	return "", "", false
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}
