load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "server",
    srcs = ["server.go"],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/log",
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
        "//pkg/sentry/seccheck/sinks/execpolicy/wire",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "server_test",
    size = "small",
    srcs = ["server_test.go"],
    library = ":server",
    deps = [
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
        "//pkg/sentry/seccheck/sinks/execpolicy/wire",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
