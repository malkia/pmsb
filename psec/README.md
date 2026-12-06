# PSEC policy files

`CreateProcessSecurityEnvironment` takes a **PSEC** buffer: a FlatBuffer whose root is
`ProcessSecurityEnvironment` and whose file identifier (bytes 4-7) is `PSEC`. The schema is
[`ProcessSecurityEnvironment.fbs`](ProcessSecurityEnvironment.fbs), vendored verbatim (MIT) from
[microsoft/mxc `external/windows-sdk/`](https://github.com/microsoft/mxc/blob/fe3f75a17a83a620ad90491bd044ef37b795c5c8/external/windows-sdk/ProcessSecurityEnvironment.fbs)
(SHA-256 of LF content `736cacef37a6c97a0cb97c7132da462a3b51811fca8f1e4076cac51085dfa516`, schema 1.1).
`flatc` comes from the BCR `flatbuffers` module (25.12.19, the version MXC pins).

## Writing one

Write the policy as FlatBuffers JSON and compile it with `flatc`. See
[`examples/learning_mode.json`](../examples/learning_mode.json) (minimal) and
[`examples/full_policy.json`](../examples/full_policy.json) (every field, commented).

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | `{major, minor}` | **Required.** Policy format version. Windows rejects fields newer than it (e.g. `fs_enumerate` in a 1.0 policy fails with `0x80070032`). |
| `capabilities` | string | Comma-separated capability names, e.g. `internetClient`, `learningModeLogging` (log denials, still deny), `permissiveLearningMode` (log and allow everything). |
| `disallow_win32k_system_calls` | bool | Block win32k (GUI) system calls. |
| `ui_restrictions` | uint64 | `JOB_OBJECT_UILIMIT_*` mask. |
| `fs_read_write` / `fs_read_only` | [string] | Absolute paths (file or directory tree) granted. Ungranted paths are denied. |
| `fs_deny` | [string] | Overrides grants. Host needs `PSE_SUPPORT_FS_DENY` (`--require fs-deny`). |
| `fs_enumerate` | [string] | 1.1+: query attributes/existence without reading contents. |
| `network_policy.egress` | table | `default_action` (`deny`/`allow`) plus `allow`/`deny` rules of `destinations` (`subnet` + `except`) and `ports` (`protocol` any/tcp/udp/icmpv4/icmpv6, `port`, `end_port`). Traffic also needs the `internetClient` capability. |
| `network_policy.proxy` | `{url}` | Alternative to direct egress rules (mutually exclusive). Host needs `PSE_SUPPORT_NETWORK_PROXY`. |
| `network_policy.ingress` | table | `default_action`, `host_loopback`. |
| `network_policy.allowed_appcontainer_peer` | string | Allowed AppContainer peer name. |

flatc's JSON reader accepts comments, unquoted keys and trailing commas, and rejects unknown
fields and a missing `version` with a line/column error. Double backslashes in paths. Scalars
equal to their schema default (`false`, `0`, `deny`) are not written to the buffer.

## Bazel

```starlark
load("//psec:psec.bzl", "psec_binary", "psec_json")

psec_binary(name = "my_policy", src = "my_policy.json")    # -> bazel-bin/<pkg>/my_policy.psec
psec_json(name = "my_policy_decoded", src = ":my_policy")  # -> bazel-bin/<pkg>/my_policy_decoded.json
```

`psec_json` also accepts a checked-in `.psec` file; set `include_defaults = True` to print default
scalars too. Do not give a `psec_json` target the same name as a source `.json` in its package.

```
bazel build //examples:all
bazel-bin\pmsb.exe run --spec bazel-bin\examples\learning_mode.psec --version 1.0 --require none -- C:\Windows\System32\cmd.exe /d /c exit 0
```

## Decoding

- `pmsb inspect <file.psec>` verifies the buffer against the vendored schema and prints it as JSON
  (via generated C++ and FlatBuffers minireflect). Fields not stored in the buffer are not shown.
- `psec_json` (above), or flatc directly:
  `flatc --json --strict-json -o <outdir> psec\ProcessSecurityEnvironment.fbs -- <file.psec>`.

For ad-hoc files, `bazel run //psec:flatc -- <args>` works, but it runs in the runfiles directory,
so pass absolute paths (e.g. `%CD%\my.json`).
