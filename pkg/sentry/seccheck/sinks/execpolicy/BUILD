load("//tools:defs.bzl", "go_library", "go_test", "proto_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

proto_library(
    name = "protocol",
    srcs = ["protocol.proto"],
    visibility = ["//visibility:public"],
)

go_library(
    name = "execpolicy",
    srcs = [
        "connect.go",
        "execpolicy.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/atomicbitops",
        "//pkg/cleanup",
        "//pkg/context",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/fd",
        "//pkg/log",
        "//pkg/sentry/seccheck",
        "//pkg/sentry/seccheck/points:points_go_proto",
        ":protocol_go_proto",
        "//pkg/sentry/seccheck/sinks/execpolicy/wire",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "execpolicy_test",
    size = "small",
    srcs = ["execpolicy_test.go"],
    library = ":execpolicy",
    deps = [
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/fd",
        "//pkg/sentry/seccheck",
        "//pkg/sentry/seccheck/points:points_go_proto",
        ":protocol_go_proto",
        "//pkg/sentry/seccheck/sinks/execpolicy/wire",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
