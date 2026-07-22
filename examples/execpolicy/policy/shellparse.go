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

// Package policy implements the deterministic decision logic for the example
// execpolicy daemon: recognizing interpreter invocations, extracting embedded
// shell programs, and evaluating a command denylist.
//
// All of this lives outside the Sentry by design. The Sentry only forwards the
// copied argv; recognizing shells and parsing programs is the daemon's job, so
// it can evolve (e.g. to a full tree-sitter parse) without touching the kernel.
package policy

import (
	"path/filepath"
	"strings"
)

// EmbeddedLanguage classifies the interpreter that an exec invokes.
type EmbeddedLanguage int

// Embedded language kinds.
const (
	EmbeddedUnknown EmbeddedLanguage = iota
	EmbeddedPOSIXShell
	EmbeddedBash
	EmbeddedZsh
	EmbeddedPython
	EmbeddedJavaScript
	EmbeddedRuby
	EmbeddedPerl
)

func (l EmbeddedLanguage) String() string {
	switch l {
	case EmbeddedPOSIXShell:
		return "posix-shell"
	case EmbeddedBash:
		return "bash"
	case EmbeddedZsh:
		return "zsh"
	case EmbeddedPython:
		return "python"
	case EmbeddedJavaScript:
		return "javascript"
	case EmbeddedRuby:
		return "ruby"
	case EmbeddedPerl:
		return "perl"
	default:
		return "unknown"
	}
}

// Resolution records how confidently the source program was extracted.
type Resolution int

// Resolution levels.
const (
	// ResolutionFullyResolved: the complete source program was extracted.
	ResolutionFullyResolved Resolution = iota
	// ResolutionPartiallyResolved: an interpreter was recognized but the source
	// could not be fully extracted.
	ResolutionPartiallyResolved
	// ResolutionIndeterminate: nothing could be extracted.
	ResolutionIndeterminate
)

func (r Resolution) String() string {
	switch r {
	case ResolutionFullyResolved:
		return "fully-resolved"
	case ResolutionPartiallyResolved:
		return "partially-resolved"
	default:
		return "indeterminate"
	}
}

// Invocation is the result of analyzing an argv.
type Invocation struct {
	// Language is the recognized interpreter, if any.
	Language EmbeddedLanguage
	// Program is the embedded source (the argument to -c / --command), if found.
	Program string
	// HasProgram is true when a -c style program was extracted.
	HasProgram bool
	// PositionalParams are the arguments after the program ($0, $1…).
	PositionalParams []string
	// Resolution records extraction confidence.
	Resolution Resolution
}

// languageForBasename maps an executable basename to a language. The basename
// is only a hint: a renamed shell is still matched by its -c behavior.
func languageForBasename(base string) EmbeddedLanguage {
	switch base {
	case "sh", "dash", "ash":
		return EmbeddedPOSIXShell
	case "bash":
		return EmbeddedBash
	case "zsh":
		return EmbeddedZsh
	case "python", "python2", "python3":
		return EmbeddedPython
	case "node", "nodejs", "bun", "deno":
		return EmbeddedJavaScript
	case "ruby":
		return EmbeddedRuby
	case "perl":
		return EmbeddedPerl
	default:
		return EmbeddedUnknown
	}
}

func isShell(l EmbeddedLanguage) bool {
	return l == EmbeddedPOSIXShell || l == EmbeddedBash || l == EmbeddedZsh
}

// Analyze inspects binaryPath and argv and extracts any embedded program.
//
// It deliberately does not rely solely on the basename: if the basename is
// unrecognized but argv presents a `-c PROGRAM` shape, it is still treated as a
// shell invocation, so a downloaded or renamed shell cannot bypass extraction.
func Analyze(binaryPath string, argv []string) Invocation {
	base := ""
	if binaryPath != "" {
		base = filepath.Base(binaryPath)
	} else if len(argv) > 0 {
		base = filepath.Base(argv[0])
	}

	// busybox multicall: `busybox sh -c ...`. Shift so the applet drives it.
	if base == "busybox" && len(argv) >= 2 {
		return Analyze("/"+argv[1], argv[1:])
	}

	lang := languageForBasename(base)
	inv := Invocation{Language: lang, Resolution: ResolutionIndeterminate}

	if isShell(lang) || lang == EmbeddedUnknown {
		if prog, params, ok := extractShellCommand(argv); ok {
			inv.Program = prog
			inv.HasProgram = true
			inv.PositionalParams = params
			inv.Resolution = ResolutionFullyResolved
			if lang == EmbeddedUnknown {
				inv.Language = EmbeddedPOSIXShell
			}
			return inv
		}
	}

	if lang != EmbeddedUnknown && !isShell(lang) {
		if prog, ok := extractInterpreterCommand(argv); ok {
			inv.Program = prog
			inv.HasProgram = true
			inv.Resolution = ResolutionPartiallyResolved
		}
	}
	return inv
}

// extractShellCommand parses a POSIX shell argv and returns the -c program plus
// the positional parameters that follow it. It handles: -c, -lc, -xec,
// --command, --command=PROG, and -- (end of options).
func extractShellCommand(argv []string) (program string, params []string, ok bool) {
	i := 1 // skip argv[0]
	for i < len(argv) {
		arg := argv[i]
		switch {
		case arg == "--":
			return "", nil, false
		case arg == "--command":
			if i+1 >= len(argv) {
				return "", nil, false
			}
			return argv[i+1], argv[i+2:], true
		case strings.HasPrefix(arg, "--command="):
			return strings.TrimPrefix(arg, "--command="), argv[i+1:], true
		case strings.HasPrefix(arg, "--"):
			i++
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			// Short flag cluster, possibly combined (-lc, -xec). If it contains
			// 'c', the program is the next argument.
			if strings.ContainsRune(arg[1:], 'c') {
				if i+1 >= len(argv) {
					return "", nil, false
				}
				return argv[i+1], argv[i+2:], true
			}
			i++
		default:
			return "", nil, false
		}
	}
	return "", nil, false
}

// extractInterpreterCommand handles non-shell interpreters that accept an
// inline program via -c/-e/--eval (python, ruby, perl, node).
func extractInterpreterCommand(argv []string) (string, bool) {
	for i := 1; i < len(argv); i++ {
		switch argv[i] {
		case "-c", "-e", "--eval":
			if i+1 < len(argv) {
				return argv[i+1], true
			}
			return "", false
		}
	}
	return "", false
}

// Commands splits a shell program into the leading command word of each simple
// command, so a denylist can be checked against a compound program.
//
// This is a lightweight approximation of a real shell parse: it splits on the
// common control operators (; & && || | and newlines), strips leading
// VAR=value assignments, and takes the first word. It is intentionally
// conservative and is the seam where a full tree-sitter parser would slot in.
func Commands(program string) []string {
	seps := []string{"&&", "||", ";", "|", "&", "\n"}
	segments := []string{program}
	for _, sep := range seps {
		var next []string
		for _, seg := range segments {
			next = append(next, strings.Split(seg, sep)...)
		}
		segments = next
	}
	var cmds []string
	for _, seg := range segments {
		fields := strings.Fields(seg)
		// Skip leading environment assignments (VAR=value).
		for len(fields) > 0 && isAssignment(fields[0]) {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		cmds = append(cmds, filepath.Base(fields[0]))
	}
	return cmds
}

func isAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i, r := range name {
		if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
			continue
		}
		if i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}
