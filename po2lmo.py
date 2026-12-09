#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compile gettext PO files to LuCI LMO catalogs using only Python 3 stdlib.

The binary layout, key construction, plural metadata and SuperFastHash logic
follow OpenWrt LuCI's po2lmo.c and documentation/LMO.md. No C compiler,
gettext package or LuCI build tree is required.

Usage: python3 po2lmo.py input.po output.lmo
"""

import re
import struct
import sys
from pathlib import Path

U32 = 0xFFFFFFFF
_DIRECTIVE = re.compile(r'^(msgctxt|msgid_plural|msgid|msgstr)(?:\[(\d+)\])?\s+(".*")\s*$')


def sfh_hash(data: bytes) -> int:
    """Paul Hsieh SuperFastHash as used by LuCI's LMO implementation."""
    length = len(data)
    if length == 0:
        return 0

    h = length & U32
    pos = 0
    rem = length & 3

    for _ in range(length >> 2):
        h = (h + data[pos] + (data[pos + 1] << 8)) & U32
        tmp = (((data[pos + 2] + (data[pos + 3] << 8)) << 11) ^ h) & U32
        h = (((h << 16) & U32) ^ tmp) & U32
        pos += 4
        h = (h + (h >> 11)) & U32

    if rem == 3:
        h = (h + data[pos] + (data[pos + 1] << 8)) & U32
        h ^= (h << 16) & U32
        h ^= (data[pos + 2] << 18) & U32
        h = (h + (h >> 11)) & U32
    elif rem == 2:
        h = (h + data[pos] + (data[pos + 1] << 8)) & U32
        h ^= (h << 11) & U32
        h = (h + (h >> 17)) & U32
    elif rem == 1:
        h = (h + data[pos]) & U32
        h ^= (h << 10) & U32
        h = (h + (h >> 1)) & U32

    h ^= (h << 3) & U32
    h = (h + (h >> 5)) & U32
    h ^= (h << 4) & U32
    h = (h + (h >> 17)) & U32
    h ^= (h << 25) & U32
    h = (h + (h >> 6)) & U32
    return h & U32


def decode_po_quoted(raw: str, path: Path, lineno: int) -> str:
    """Decode PO quoting like LuCI's po2lmo.c (only \\" and \\\\ are unescaped)."""
    raw = raw.strip()
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        raise ValueError(f"{path}:{lineno}: expected a quoted PO string")

    body = raw[1:-1]
    out = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == '\\' and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in ('"', '\\'):
                out.append(nxt)
            else:
                # po2lmo.c retains the backslash for e.g. \\n and \\t.
                out.append('\\' + nxt)
            i += 2
        else:
            if ch == '"':
                raise ValueError(f"{path}:{lineno}: unescaped quote in PO string")
            out.append(ch)
            i += 1
    return ''.join(out)


def new_message():
    return {"ctxt": None, "id": None, "plural": None, "vals": {}, "plural_num": -1}


def add_lmo_entry(payload: bytearray, entries: list, key: bytes, value: bytes,
                  val_id: int) -> None:
    key_id = sfh_hash(key)
    val_hash = sfh_hash(value)
    if key_id == val_hash:
        return
    offset = len(payload)
    payload.extend(value)
    payload.extend(b'\0' * ((-len(value)) % 4))
    entries.append((key_id, val_id, offset, len(value)))


def compile_po(po_path: Path) -> bytes:
    text = po_path.read_text(encoding="utf-8-sig")
    msg = new_message()
    current = None
    payload = bytearray()
    entries = []

    def flush_message():
        nonlocal msg
        msgid = msg["id"]
        msgstrs = msg["vals"]
        plural_num = msg["plural_num"]

        if msgid is not None and msgid != "" and 0 in msgstrs:
            val_id = plural_num + 1
            for i in range(max(plural_num, 0) + 1):
                value = msgstrs.get(i)
                if not value:
                    continue
                if msg["ctxt"] is not None and msg["plural"] is not None:
                    key = msg["ctxt"] + "\x01" + msgid + "\x02" + str(i)
                elif msg["ctxt"] is not None:
                    key = msg["ctxt"] + "\x01" + msgid
                elif msg["plural"] is not None:
                    key = msgid + "\x02" + str(i)
                else:
                    key = msgid
                add_lmo_entry(payload, entries, key.encode("utf-8"), value.encode("utf-8"), val_id)

        # The empty msgid header carries Plural-Forms metadata at key hash 0.
        elif msgid == "" and 0 in msgstrs:
            header = msgstrs[0]
            for field in header.split("\\n"):
                if field[:14].lower() == "plural-forms: ":
                    value = field[14:].encode("utf-8")
                    offset = len(payload)
                    payload.extend(value)
                    payload.extend(b'\0' * ((-len(value)) % 4))
                    entries.append((0, 0, offset, len(value)))
                    break

        msg = new_message()

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue

        match = _DIRECTIVE.match(stripped)
        if match:
            field, index_text, quoted = match.groups()
            if field == "msgctxt":
                if msg["id"] is not None or 0 in msg["vals"]:
                    flush_message()
                else:
                    msg["ctxt"] = None
                current = ("ctxt", None)
            elif field == "msgid":
                if msg["id"] is not None or 0 in msg["vals"]:
                    flush_message()
                else:
                    msg["id"] = None
                current = ("id", None)
            elif field == "msgid_plural":
                current = ("plural", None)
            elif field == "msgstr":
                idx = int(index_text) if index_text is not None else 0
                if idx >= 10:
                    raise ValueError(f"{po_path}:{lineno}: LuCI LMO supports at most 10 plural forms")
                msg["plural_num"] = idx
                msg["vals"][idx] = ""
                current = ("vals", idx)

            value = decode_po_quoted(quoted, po_path, lineno)
            if current[0] == "vals":
                msg["vals"][current[1]] += value
            else:
                msg[current[0]] = (msg.get(current[0]) or "") + value
            continue

        # PO continuation string, appended to the previously selected field.
        if stripped.startswith('"') and current is not None:
            value = decode_po_quoted(stripped, po_path, lineno)
            if current[0] == "vals":
                msg["vals"][current[1]] += value
            else:
                msg[current[0]] = (msg.get(current[0]) or "") + value
            continue

        raise ValueError(f"{po_path}:{lineno}: unsupported PO syntax: {stripped}")

    if msg["id"] is not None or msg["ctxt"] is not None or msg["vals"]:
        flush_message()

    if not payload:
        return b""

    # LMO index: sorted by key hash, four big-endian uint32 fields per record.
    entries.sort(key=lambda entry: entry[0])
    index = b''.join(struct.pack('>IIII', *entry) for entry in entries)
    return bytes(payload) + index + struct.pack('>I', len(payload))


def main(argv: list) -> int:
    if len(argv) != 3:
        print(f"Usage: {Path(argv[0]).name} input.po output.lmo", file=sys.stderr)
        return 2

    source = Path(argv[1])
    destination = Path(argv[2])
    try:
        compiled = compile_po(source)
        if compiled:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(compiled)
            print(f"compiled {source} -> {destination} ({len(compiled)} bytes)")
        else:
            destination.unlink(missing_ok=True)
            print(f"no translated entries in {source}; no LMO file created")
    except (OSError, UnicodeError, ValueError, struct.error) as exc:
        print(f"po2lmo.py: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
