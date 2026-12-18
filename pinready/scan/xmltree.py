"""A tiny XML element tree shared by the text, binary (AXML) and protobuf parsers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator


@dataclass
class Node:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["Node"] = field(default_factory=list)
    text: str = ""

    def iter(self, tag: str | None = None) -> Iterator["Node"]:
        if tag is None or self.tag == tag:
            yield self
        for c in self.children:
            yield from c.iter(tag)

    def find_all(self, tag: str) -> list["Node"]:
        return [c for c in self.children if c.tag == tag]

    def attr(self, name: str, default: str | None = None) -> str | None:
        """Attribute by local name, ignoring any namespace prefix."""
        if name in self.attrs:
            return self.attrs[name]
        for k, v in self.attrs.items():
            if k.rsplit(":", 1)[-1].rsplit("}", 1)[-1] == name:
                return v
        return default


MAX_XML_TEXT = 8 * 1024 * 1024


def parse_text_xml(data: bytes) -> Node:
    """Parse plain-text XML (source trees, raw config files). Rejects DTDs."""
    import xml.etree.ElementTree as ET

    if len(data) > MAX_XML_TEXT:
        raise ValueError("XML file too large")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("XML with DTD/entities is not accepted")
    root = ET.fromstring(data)

    def conv(e) -> Node:
        tag = e.tag.rsplit("}", 1)[-1] if isinstance(e.tag, str) else ""
        attrs = {k.rsplit("}", 1)[-1]: v for k, v in e.attrib.items()}
        return Node(tag, attrs, [conv(c) for c in e], (e.text or "").strip())

    return conv(root)
