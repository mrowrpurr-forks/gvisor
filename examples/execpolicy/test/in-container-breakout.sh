#!/bin/bash
# Locates the built binaries and runs the security breakout suite. Intended for
# a privileged container so runsc can create sandboxes.
set -u
cd /gvisor || exit 1

RUNSC="$(find bazel-bin/runsc -name runsc -type f 2>/dev/null | head -1)"
EXECPOLICY="$(find bazel-bin/examples/execpolicy -name execpolicy -type f 2>/dev/null | head -1)"
[ -x "$RUNSC" ] || { echo "runsc binary not found"; exit 1; }
[ -x "$EXECPOLICY" ] || { echo "execpolicy binary not found"; exit 1; }

export RUNSC EXECPOLICY
export CONFIG=/gvisor/examples/execpolicy/pod_init.json
export SOCK=/tmp/execpolicy.sock
export SRC=/gvisor/examples/execpolicy/test/breakout.c

exec bash /gvisor/examples/execpolicy/test/run-breakout.sh
