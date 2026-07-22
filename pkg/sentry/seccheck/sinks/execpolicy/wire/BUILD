load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "wire",
    srcs = ["wire.go"],
    visibility = ["//:sandbox"],
    deps = [
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "wire_test",
    size = "small",
    srcs = ["wire_test.go"],
    library = ":wire",
    deps = [
        "//pkg/sentry/seccheck/sinks/execpolicy:protocol_go_proto",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
