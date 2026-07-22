load("//tools:defs.bzl", "go_binary")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "execpolicy",
    srcs = ["main.go"],
    visibility = ["//visibility:public"],
    deps = [
        "//examples/execpolicy/policy",
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
        "//pkg/sentry/seccheck/sinks/execpolicy/server",
    ],
)
