"""Rules for authoring and decoding PSEC (ProcessSecurityEnvironment) FlatBuffers.

These rules run flatc directly (no genrule/bash), so they work with the default
Windows Bazel setup.

  psec_binary: JSON policy  -> <name>.psec  (the bytes passed to CreateProcessSecurityEnvironment)
  psec_json:   .psec buffer -> <name>.json  (decoded back to JSON for review/diffing)
  psec_cc_header: schema    -> <schema>_generated.h (C++ reader with minireflect type tables)
"""

_SCHEMA = Label("//psec:ProcessSecurityEnvironment.fbs")
_FLATC = Label("@flatbuffers//:flatc")

def _stem(file):
    if file.extension:
        return file.basename[:-(len(file.extension) + 1)]
    return file.basename

_COMMON_ATTRS = {
    "schema": attr.label(
        default = _SCHEMA,
        allow_single_file = [".fbs"],
        doc = "FlatBuffers schema; defaults to the vendored PSEC schema.",
    ),
    "_flatc": attr.label(
        default = _FLATC,
        executable = True,
        cfg = "exec",
    ),
}

def _psec_binary_impl(ctx):
    src = ctx.file.src

    # flatc names its output after the input file, so compile into a private
    # directory and expose the result under the target's name.
    compiled = ctx.actions.declare_file("_%s_flatc/%s.bin" % (ctx.label.name, _stem(src)))
    args = ctx.actions.args()
    args.add("--binary")
    args.add("-o", compiled.dirname)
    args.add(ctx.file.schema)
    args.add(src)
    ctx.actions.run(
        executable = ctx.executable._flatc,
        arguments = [args],
        inputs = [ctx.file.schema, src],
        outputs = [compiled],
        mnemonic = "PsecCompile",
        progress_message = "Compiling PSEC policy %{label}",
    )

    out = ctx.actions.declare_file(ctx.label.name + ".psec")
    ctx.actions.symlink(output = out, target_file = compiled)
    return [DefaultInfo(files = depset([out]), runfiles = ctx.runfiles(files = [out]))]

psec_binary = rule(
    implementation = _psec_binary_impl,
    doc = "Compiles a JSON policy into a PSEC FlatBuffer named <name>.psec.",
    attrs = dict(_COMMON_ATTRS, src = attr.label(
        mandatory = True,
        allow_single_file = [".json"],
        doc = "Policy written as FlatBuffers JSON against the schema (comments are allowed).",
    )),
)

def _psec_json_impl(ctx):
    src = ctx.file.src
    decoded = ctx.actions.declare_file("_%s_flatc/%s.json" % (ctx.label.name, _stem(src)))
    args = ctx.actions.args()
    args.add_all(["--json", "--strict-json"])
    if ctx.attr.include_defaults:
        args.add("--defaults-json")
    args.add("-o", decoded.dirname)
    args.add(ctx.file.schema)
    args.add("--")
    args.add(src)
    ctx.actions.run(
        executable = ctx.executable._flatc,
        arguments = [args],
        inputs = [ctx.file.schema, src],
        outputs = [decoded],
        mnemonic = "PsecDecode",
        progress_message = "Decoding PSEC buffer %{label}",
    )

    out = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.symlink(output = out, target_file = decoded)
    return [DefaultInfo(files = depset([out]))]

psec_json = rule(
    implementation = _psec_json_impl,
    doc = "Decodes a PSEC FlatBuffer (file or psec_binary target) into <name>.json.",
    attrs = dict(_COMMON_ATTRS, src = attr.label(
        mandatory = True,
        allow_single_file = True,
        doc = "Serialized PSEC buffer; flatc rejects it unless its identifier is PSEC.",
    ), include_defaults = attr.bool(
        default = False,
        doc = "Also print scalar fields whose value equals the schema default.",
    )),
)

def _psec_cc_header_impl(ctx):
    schema = ctx.file.schema
    header = ctx.actions.declare_file(_stem(schema) + "_generated.h")
    args = ctx.actions.args()
    args.add_all(["--cpp", "--reflect-names"])
    args.add("-o", header.dirname)
    args.add(schema)
    ctx.actions.run(
        executable = ctx.executable._flatc,
        arguments = [args],
        inputs = [schema],
        outputs = [header],
        mnemonic = "PsecCcHeader",
        progress_message = "Generating C++ reader for %{label}",
    )
    return [DefaultInfo(files = depset([header]))]

psec_cc_header = rule(
    implementation = _psec_cc_header_impl,
    doc = "Generates the C++ reader header (with minireflect type tables) for the schema.",
    attrs = _COMMON_ATTRS,
)
