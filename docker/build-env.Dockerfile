# Reusable build/test environment for the execpolicy work.
#
# Bakes a line-ending-normalized copy of the source into a Linux image. Run
# bazel against it with the persistent cache volume mounted, e.g.:
#
#   docker build -f docker/build-env.Dockerfile -t gvisor-execpolicy-env .
#   docker run --rm -v gvisor-bazel-cache:/root/.cache/bazel gvisor-execpolicy-env \
#     bazel test //pkg/sentry/seccheck/sinks/execpolicy:execpolicy_test
#
# Editing source only re-runs the fast COPY + dos2unix layers; bazel reuses the
# cached dependency graph from the volume.
FROM gvisor.dev/images/default:latest

RUN apt-get update && apt-get install -y --no-install-recommends dos2unix \
    && rm -rf /var/lib/apt/lists/*

COPY . /gvisor
WORKDIR /gvisor

RUN find . -path ./.git -prune -o -type f -print | xargs -r dos2unix -q

ENTRYPOINT []
