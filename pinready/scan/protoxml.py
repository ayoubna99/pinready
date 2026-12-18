"""aapt2 protobuf XML (Android App Bundle) parser, pure Python.

AAB stores AndroidManifest.xml and res/xml/*.xml as aapt.pb.XmlNode messages
(frameworks/base/tools/aapt2/Resources.proto):

  XmlNode      { 1: XmlElement element | 2: string text | 3: SourcePosition }
  XmlElement   { 1: ns decl*, 2: namespace_uri, 3: name, 4: XmlAttribute*, 5: XmlNode child* }
  XmlAttribute { 1: namespace_uri, 2: name, 3: value, 4: source, 5: resource_id, 6: Item compiled_item }
  Item         { 1: Reference ref, 2: String str, 3: RawString, ..., 7: Primitive prim }
  Reference    { 1: type, 2: id, 3: name }
  Primitive    { ..., 8: boolean_value, 6: int_decimal_value, 7: int_hexadecimal_value }
"""

from __future__ import annotations

from .axml import ANDROID_ATTRS
from .xmltree import Node


class ProtoError(ValueError):
    pass


def _varint(b: bytes, p: int) -> tuple[int, int]:
    shift = val = 0
    while True:
        if p >= len(b) or shift > 63:
            raise ProtoError("truncated varint")
        c = b[p]
        p += 1
        val |= (c & 0x7F) << shift
        if not c & 0x80:
            return val, p
        shift += 7


def fields(b: bytes) -> list[tuple[int, int, object]]:
    """Decode one message level: [(field_number, wire_type, value)]."""
    out, p = [], 0
    while p < len(b):
        key, p = _varint(b, p)
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, p = _varint(b, p)
        elif wt == 1:
            v, p = b[p:p + 8], p + 8
        elif wt == 2:
            n, p = _varint(b, p)
            if p + n > len(b):
                raise ProtoError("truncated field")
            v, p = b[p:p + n], p + n
        elif wt == 5:
            v, p = b[p:p + 4], p + 4
        else:
            raise ProtoError(f"unsupported wire type {wt}")
        out.append((fn, wt, v))
    return out


def _s(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


def _item_value(b: bytes) -> str:
    for fn, wt, v in fields(b):
        if fn == 1 and wt == 2:  # Reference
            ref = dict((f, val) for f, _, val in fields(v))
            if 3 in ref and ref[3]:
                return "@" + _s(ref[3])
            return f"@0x{ref.get(2, 0):08x}"
        if fn in (2, 3) and wt == 2:  # String / RawString
            sub = dict((f, val) for f, _, val in fields(v))
            return _s(sub.get(1, b""))
        if fn == 7 and wt == 2:  # Primitive
            for pf, _, pv in fields(v):
                if pf == 8:
                    return "true" if pv else "false"
                if pf in (6, 7):
                    return str(pv)
    return ""


def _element(b: bytes, depth: int) -> Node:
    if depth > 64:
        raise ProtoError("XML nested too deeply")
    node = Node("")
    for fn, wt, v in fields(b):
        if fn == 3 and wt == 2:
            node.tag = _s(v)
        elif fn == 4 and wt == 2:
            a = {f: val for f, _, val in fields(v)}
            name = _s(a.get(2, b""))
            if not name and a.get(5):
                name = ANDROID_ATTRS.get(a[5], f"attr_0x{a[5]:08x}")
            value = _s(a.get(3, b""))
            if not value and 6 in a:
                value = _item_value(a[6])
            node.attrs[name] = value
        elif fn == 5 and wt == 2:
            child = _node(v, depth + 1)
            if isinstance(child, Node):
                node.children.append(child)
            elif child:
                node.text += child.strip()
    return node


def _node(b: bytes, depth: int = 0):
    for fn, wt, v in fields(b):
        if fn == 1 and wt == 2:
            return _element(v, depth)
        if fn == 2 and wt == 2:
            return _s(v)
    return None


def parse_proto_xml(data: bytes) -> Node:
    root = _node(data)
    if not isinstance(root, Node) or not root.tag:
        raise ProtoError("not a protobuf XmlNode")
    return root
