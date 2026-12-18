"""Android binary XML (AXML) parser, pure Python.

Covers what pinready needs from compiled APK XML: AndroidManifest.xml and
res/xml/*.xml (network_security_config). Resource references come back as
"@0x7f120001"; android: attributes whose names were stripped are recovered
from the resource map.
"""

from __future__ import annotations

import struct

from .xmltree import Node

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NS = 0x0100
RES_XML_END_NS = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

UTF8_FLAG = 0x100
NO_INDEX = 0xFFFFFFFF

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_BOOLEAN = 0x12

ANDROID_ATTRS = {
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010527: "networkSecurityConfig",
    0x01010003: "name",
}


class AXMLError(ValueError):
    pass


def is_axml(data: bytes) -> bool:
    return len(data) >= 8 and struct.unpack_from("<HH", data, 0) == (RES_XML, 8)


def _string_pool(data: bytes, off: int) -> list[str]:
    _, hsize, size, count, _styles, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", data, off)
    if count > 1_000_000 or off + size > len(data):
        raise AXMLError("bad string pool")
    utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from(f"<{count}I", data, off + hsize)
    base = off + strings_start
    out = []
    for o in offsets:
        p = base + o
        try:
            if utf8:
                n = data[p]
                p += 2 if n & 0x80 else 1
                n = data[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(data[p:p + n].decode("utf-8", "replace"))
            else:
                (n,) = struct.unpack_from("<H", data, p)
                p += 2
                if n & 0x8000:
                    (lo,) = struct.unpack_from("<H", data, p)
                    n = ((n & 0x7FFF) << 16) | lo
                    p += 2
                out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _typed(strings: list[str], dtype: int, val: int) -> str:
    if dtype == TYPE_STRING and val < len(strings):
        return strings[val]
    if dtype == TYPE_REFERENCE:
        return f"@0x{val:08x}"
    if dtype == TYPE_BOOLEAN:
        return "true" if val else "false"
    if dtype == TYPE_INT_HEX:
        return f"0x{val:x}"
    if dtype == TYPE_INT_DEC:
        return str(val if val < 0x80000000 else val - 0x100000000)
    return str(val)


def parse_axml(data: bytes) -> Node:
    if not is_axml(data):
        raise AXMLError("not binary XML")
    strings: list[str] = []
    resmap: list[int] = []
    stack: list[Node] = []
    root: Node | None = None
    off = 8
    end = min(len(data), struct.unpack_from("<I", data, 4)[0] or len(data))
    s = lambda i: strings[i] if i != NO_INDEX and i < len(strings) else ""  # noqa: E731
    while off + 8 <= end:
        ctype, hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8 or off + csize > len(data):
            break
        if ctype == RES_STRING_POOL:
            strings = _string_pool(data, off)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - hsize) // 4
            resmap = list(struct.unpack_from(f"<{n}I", data, off + hsize))
        elif ctype == RES_XML_START_ELEMENT:
            ext = off + hsize
            _ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", data, ext)
            node = Node(s(name))
            for i in range(acount):
                a = ext + astart + i * asize
                ans, aname, raw, _sz, _r0, dtype, val = struct.unpack_from("<IIIHBBI", data, a)
                key = s(aname)
                if (not key or key.isdigit()) and aname < len(resmap):
                    key = ANDROID_ATTRS.get(resmap[aname], f"attr_0x{resmap[aname]:08x}")
                node.attrs[key] = s(raw) if raw != NO_INDEX else _typed(strings, dtype, val)
            if stack:
                stack[-1].children.append(node)
            else:
                root = root or node
            stack.append(node)
        elif ctype == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()
        elif ctype == RES_XML_CDATA:
            (idx,) = struct.unpack_from("<I", data, off + hsize)
            if stack:
                stack[-1].text += s(idx).strip()
        off += csize
    if root is None:
        raise AXMLError("no elements")
    return root
