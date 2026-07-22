# Self-contained build/test image for the execpolicy sink.
#
# Copies the source tree into a Linux image and normalizes line endings so the
# Windows (CRLF) checkout builds cleanly under bazel. Runs the execpolicy unit
# test as the final build step, so `docker build` fails iff the test fails.
FROM gvisor.dev/images/default:latest

# dos2unix skips binary files, so it is safe to run across the whole tree.
RUN apt-get update && apt-get install -y --no-install-recommends dos2unix \
    && rm -rf /var/lib/apt/lists/*

COPY . /gvisor
WORKDIR /gvisor

# Strip CR from every text file bazel might execute or parse (shell scripts,
# Starlark, BUILD/WORKSPACE). Binary fixtures are left untouched by dos2unix.
RUN find . -path ./.git -prune -o -type f -print | xargs -r dos2unix -q

RUN bazel test --color=no --curses=no --test_output=all \
    //pkg/sentry/seccheck/sinks/execpolicy:execpolicy_test
