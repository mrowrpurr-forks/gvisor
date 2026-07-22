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

import "testing"

func TestIsAssignment(t *testing.T) {
	for _, tc := range []struct {
		tok  string
		want bool
	}{
		{"FOO=1", true},
		{"foo_bar=x", true},
		{"A1=2", true},
		{"=x", false},
		{"1FOO=x", false},
		{"echo", false},
		{"a-b=x", false},
	} {
		if got := isAssignment(tc.tok); got != tc.want {
			t.Errorf("isAssignment(%q) = %v, want %v", tc.tok, got, tc.want)
		}
	}
}

func TestResolutionString(t *testing.T) {
	if ResolutionFullyResolved.String() != "fully-resolved" {
		t.Errorf("unexpected string: %q", ResolutionFullyResolved.String())
	}
}

func TestInterpreterExtraction(t *testing.T) {
	inv := Analyze("/usr/bin/python3", []string{"python3", "-c", "print(1)"})
	if !inv.HasProgram || inv.Program != "print(1)" {
		t.Errorf("python -c extraction failed: %+v", inv)
	}
	if inv.Resolution != ResolutionPartiallyResolved {
		t.Errorf("resolution = %v, want partially-resolved", inv.Resolution)
	}
}
