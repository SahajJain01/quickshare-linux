# Third-party notices

The `src/quickshare` implementation is adapted from [quickshare-cli-py](https://github.com/adityatelange/quickshare-cli-py), commit `891c73b88720587470cec602bfe5a9cc321ef25a`, copyright Aditya Telange, MIT license. The original license is in `quickshare-cli-py-MIT.txt`. The source is modified and should not be assumed safe merely because it is upstream-derived.

Files in `proto/` and generated protobuf bindings derive from Google's Nearby and UKEY2 sources. Their individual headers identify the original authors and Apache License 2.0 terms; a copy of the Apache license is in `Apache-2.0.txt`. Bindings were regenerated using an existing protoc 3.21.12 for a Python compatibility experiment, and imports were adapted for this package.

## Narrow provisioning-capability schema extension

- **Upstream:** Google LLC, Nearby Connections, `sharing/proto/wire_format.proto`, commit `d128b5fca30b3fa8d4642f8c75dd9e314e090e74` ([complete upstream change](https://chromium.googlesource.com/external/github.com/google/nearby-connections/+/d128b5fca30b3fa8d4642f8c75dd9e314e090e74%5E!/)). Field identity was established by the prior upstream-source inspection; this offline implementation does not claim a fresh network retrieval.
- **Imported declaration:** `nearby.sharing.service.proto.PairedKeyEncryptionFrame` gains only `optional bool supports_provisioning = 5;` (protobuf varint wire type 0). The original `Copyright 2023 Google LLC` and Apache-2.0 header in `proto/wire_format.proto` are retained. This section identifies the local modification; it is not a new upstream NOTICE or a relicensing of Google's schema.
- **Deliberate exclusions:** this is not an import of the complete upstream commit. In particular, the accompanying `SHOULD_PROVISION` result enum is **not** added or accepted. Neither value of this capability flag initiates provisioning, QR/binding trust, PIN suppression, local approval, visibility changes or file access. Absence has the same local policy behavior. Encryption, canonical wire scanning, duplicate/unknown-field rejection, required key data, paired-result validation and explicit per-offer consent remain mandatory.

### Descriptor-only generation, without installing a compiler

The existing bindings' protoc-3.21.12 builder/import scaffolding is retained. For this extension, neither `protoc` nor `grpc_tools` was available or installed. The already installed `protobuf==7.37.0` library's `FileDescriptorProto` and `SerializeToString(deterministic=True)` generated the one-field descriptor delta. Its serialized size increases by 31 bytes; the encryption message starts at 4739 as before and ends at 4903 instead of 4872. Later `_serialized_start`/`_serialized_end` annotations shift by 31; earlier offsets and all other schema content remain unchanged. These annotations are also checked against the actual serialized messages, including under the pure-Python runtime.

Pinned SHA-256 identities:

| Input/output | SHA-256 |
| --- | --- |
| Original `wire_format.proto` | `4eca3f5236b9256c1d20c2fb3a71516dda8d293abc222d5d8adfb7e897773e47` |
| Original `wire_format_pb2.py` | `cfa64e1f10effdf0f386442afddbed40eb2c843ff61b902a1987fba3f2f2e86e` |
| Original serialized `FileDescriptorProto` | `46a408905ccbc43dcd94cbcf8830b40eb3115dbfb9c26be1318ee43c0d3924f0` |
| Extended serialized `FileDescriptorProto` | `9ebd6c099a68e8e03c33332754555c208eaa59559d8a9cdbad143b2ced15b4f8` |
| Extended `wire_format_pb2.py` | `54b6b9bd2a6fb24ca96157daf12150fc2b557e3ca57c5872f2d94a96c3d1bad1` |

For exact module reproduction, save the following Python block outside the source tree and run it with the existing environment against the preserved original `wire_format_pb2.py` (the original-module hash above is enforced). It writes only to stdout; redirect to an owned scratch file and compare with `src/quickshare/proto/wire_format_pb2.py`. Both `PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=upb` and `=python` reproduce the same module bytes. This is a closed, pinned descriptor transformation, **not** a general `.proto` compiler; the tests separately compare the source message declaration with the descriptor and prove removing just field 5 recovers the original descriptor hash.

```python
"""Render the exact one-field pb2 extension from its pinned original module."""
import ast
import hashlib
from pathlib import Path
import re
import sys
from google.protobuf import descriptor_pb2


def serialized_literal(source):
    calls = [node for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
             and node.func.attr == "AddSerializedFile"]
    assert len(calls) == 1
    value = ast.literal_eval(calls[0].args[0])
    assert type(value) is bytes
    return value


def varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def replace_once(source, old, new):
    assert source.count(old) == 1
    return source.replace(old, new, 1)


def render(source):
    assert hashlib.sha256(source.encode()).hexdigest() == (
        "cfa64e1f10effdf0f386442afddbed40eb2c843ff61b902a1987fba3f2f2e86e")
    original = serialized_literal(source)
    assert hashlib.sha256(original).hexdigest() == (
        "46a408905ccbc43dcd94cbcf8830b40eb3115dbfb9c26be1318ee43c0d3924f0")
    descriptor = descriptor_pb2.FileDescriptorProto.FromString(original)
    assert descriptor.SerializeToString(deterministic=True) == original
    message = next(item for item in descriptor.message_type
                   if item.name == "PairedKeyEncryptionFrame")
    assert [field.number for field in message.field] == [1, 2, 3, 4]
    old_body = message.SerializeToString(deterministic=True)
    stop = original.index(old_body) + len(old_body)
    field = message.field.add(name="supports_provisioning", number=5,
        label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL,
        type=descriptor_pb2.FieldDescriptorProto.TYPE_BOOL)
    new_body = message.SerializeToString(deterministic=True)
    encoded = descriptor.SerializeToString(deterministic=True)
    assert hashlib.sha256(encoded).hexdigest() == (
        "9ebd6c099a68e8e03c33332754555c208eaa59559d8a9cdbad143b2ced15b4f8")
    # Keep the compiler's unchanged escaping/boilerplate rather than reformatting it.
    escape = lambda value: repr(value)[2:-1]
    suffix = r"\n\x18PairedKeyEncryptionFrame"
    source = replace_once(source, escape(varint(len(old_body))) + suffix,
                          escape(varint(len(new_body))) + suffix)
    tail = r"qr_code_handshake_data\x18\x04 \x01(\x0c"
    field_bytes = field.SerializeToString(deterministic=True)
    addition = b"\x12" + varint(len(field_bytes)) + field_bytes
    source = replace_once(source, tail, tail + escape(addition))
    delta = len(encoded) - len(original)
    source = re.sub(r"(\._serialized_(?:start|end)=)(\d+)",
        lambda match: match[1] + str(int(match[2]) + (delta if int(match[2]) >= stop else 0)),
        source)
    source = replace_once(source, "# source: wire_format.proto\n",
        "# Descriptor-only extension: supports_provisioning (tag 5); third_party/NOTICE.md.\n"
        "# source: wire_format.proto\n")
    assert serialized_literal(source) == encoded
    return source


if __name__ == "__main__":
    sys.stdout.write(render(Path(sys.argv[1]).read_text(encoding="utf-8")))
```

Compatibility verification uses Python 3.14.4, protobuf 7.37.0's upb and pure-Python implementations, handcrafted tag-5 bytes and encrypted two-ended loopback with synthetic content and in-memory advertisements. It establishes no new Android interoperability result. Provisioning behavior, additional Android controls and actual Android-to-Linux completion still require separate evidence and explicit live-test approval.
