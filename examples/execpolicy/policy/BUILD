load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "policy",
    srcs = [
        "policy.go",
        "shellparse.go",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "policy_test",
    size = "small",
    srcs = [
        "policy_test.go",
        "shellparse_test.go",
    ],
    library = ":policy",
    deps = [
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
    ],
)
