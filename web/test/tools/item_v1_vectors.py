#!/usr/bin/env python3
"""Reference generator of vectors/item-v1.json (AMENDMENT-item.md).

Independent of the Kotlin implementation: item JSON via json.dumps, the zip profile written by hand with struct,
share-v2 encryption with the `cryptography` package (checked against the c-text vector of share-v2.json first).
Every generated bundle is also opened with Python's zipfile and must pass testzip().

Usage: python3 -I tools/item_v1_vectors.py > vectors/item-v1.json   (from oneSafe6_common/share-protocol)
"""

import base64
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
import zlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
SHARE_V2 = json.load(open(os.path.join(HERE, "..", "vectors", "share-v2.json"), encoding="utf-8"))
INPUTS = SHARE_V2["inputs"]
K1 = bytes.fromhex(INPUTS["k1"])
K2 = bytes.fromhex(INPUTS["k2"])
SHARE_ID = INPUTS["shareId"]
RECIPIENT = INPUTS["recipient"]
SALT = bytes.fromhex(INPUTS["saltA"])
RECORD_BYTES = 65472


# --- share-v2 (SPEC §2.2–2.6) -------------------------------------------------------------------------------------

def run_header(salt):
    return b"OS\x02\x00\x00\x00\x00\x00" + salt


def run_key(mode, header):
    share_id = SHARE_ID.encode()
    recipient = RECIPIENT.strip().lower().encode()
    info = (b"share-v2\x00" + bytes([mode]) + struct.pack(">H", len(share_id)) + share_id
            + struct.pack(">H", len(recipient)) + recipient + header)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=header[8:24], info=info).derive(K1 + K2)


def encrypt_stored(payload, salt=SALT):
    header = run_header(salt)
    aes = AESGCM(run_key(0, header))
    records = max(1, -(-len(payload) // RECORD_BYTES))
    out = bytearray(header)
    for i in range(records):
        final = 1 if i == records - 1 else 0
        nonce = i.to_bytes(11, "big") + bytes([final])
        out += aes.encrypt(nonce, payload[i * RECORD_BYTES:(i + 1) * RECORD_BYTES], None)
    return bytes(out)


def container(head_json, content):
    head = head_json.encode()
    return struct.pack(">I", len(head)) + head + content


def check_share_v2():
    entry = next(c for c in SHARE_V2["containers"] if c["name"] == "c-text")
    payload = container(entry["headJson"], entry["text"].encode())
    assert payload.hex() == entry["payloadHex"]
    assert encrypt_stored(payload, bytes.fromhex(entry["salt"])).hex() == entry["blobHex"]


# --- item JSON (§1) ----------------------------------------------------------------------------------------------

def js(value):
    """JSON.stringify for the strings used here (no lone surrogates)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def item_json(item):
    parts = ['{"v":1', ',"name":' + js(item["name"])]
    if item.get("iconHex"):
        parts.append(',"icon":' + js(base64.b64encode(bytes.fromhex(item["iconHex"])).decode()))
    fields = []
    for f in item["fields"]:
        if "file" in f:
            fields.append('{"label":%s,"kind":%s,"file":%s,"size":%d}' % (js(f["label"]), js(f["kind"]), js(f["file"]), f["size"]))
        else:
            fields.append('{"label":%s,"kind":%s,"value":%s,"secret":%s}'
                          % (js(f["label"]), js(f["kind"]), js(f["value"]), "true" if f["secret"] else "false"))
    parts.append(',"fields":[' + ",".join(fields) + "]}")
    return "".join(parts)


def summary(item):
    lines = [item["name"], ""] + ["%s : %s" % (f["label"], f["value"]) for f in item["fields"] if "file" not in f]
    return "\n".join(lines) + "\n"


# --- zip profile (§4) --------------------------------------------------------------------------------------------

def zip_bundle(entries):
    """entries: (name, data, descriptor). STORE, UTF-8 flag, DOS 1980-01-01 00:00, no ZIP64 needed here."""
    out = bytearray()
    central = bytearray()
    for name, data, descriptor in entries:
        raw = name.encode()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        flags = 0x0800 | (0x0008 if descriptor else 0)
        offset = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, 0, 0, 0x21, 0 if descriptor else crc,
                           len(data), len(data), len(raw), 0) + raw + data
        if descriptor:
            out += struct.pack("<IIII", 0x08074B50, crc, len(data), len(data))
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 63, 20, flags, 0, 0, 0x21, crc, len(data), len(data),
                               len(raw), 0, 0, 0, 0, 0, offset) + raw
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(central), len(out), 0)
    archive = bytes(out + central + end)
    with zipfile.ZipFile(io.BytesIO(archive)) as check:
        assert check.testzip() is None
        assert [i.filename for i in check.infolist()] == [e[0] for e in entries]
        for (name, data, _), info in zip(entries, check.infolist()):
            assert check.read(info) == data and info.compress_type == zipfile.ZIP_STORED
    return archive


def pattern(n):
    return bytes(j % 251 for j in range(n))


# --- vectors -----------------------------------------------------------------------------------------------------

ITEM_BASIC = {
    "name": "Compte bancaire",
    "fields": [
        {"label": "Identifiant", "kind": "text", "value": "alice", "secret": False},
        {"label": "Mot de passe", "kind": "password", "value": "c0rrect horse", "secret": True},
        {"label": "Code OTP", "kind": "otp", "value": "otpauth://totp/oneSafe:alice?secret=JBSWY3DPEHPK3PXP&issuer=oneSafe",
         "secret": True},
        {"label": "Champ futur", "kind": "futureKind", "value": "x", "secret": False},
    ],
}

ITEM_ESCAPES = {
    "name": "Café 😀 \"cité\" \\ é",
    "iconHex": "89504e470d0a1a0a0000000d49484452",
    "fields": [
        {"label": "Note\tmultiligne", "kind": "note", "value": "Ligne 1\nLigne 2\r\n\u0001\u001f\u007f /", "secret": False},
        {"label": "", "kind": "text", "value": "", "secret": False},
    ],
}

BUNDLE_ITEM = {
    "name": "Compte bancaire",
    "fields": [
        {"label": "Identifiant", "kind": "text", "value": "alice", "secret": False},
        {"label": "Mot de passe", "kind": "password", "value": "c0rrect horse", "secret": True},
        {"label": "RIB.pdf", "kind": "file", "fileName": "RIB.pdf", "file": "RIB.pdf", "contentLength": 100},
        {"label": "Note", "kind": "note", "value": "Ligne 1\nLigne 2", "secret": False},
        {"label": "rib.PDF", "kind": "file", "fileName": "rib.PDF", "file": "rib (2).PDF", "contentLength": 0},
        {"label": "passwd", "kind": "photo", "fileName": "../../etc/passwd", "file": "_.._etc_passwd", "contentLength": 70000},
    ],
}


def item_vector(name, item):
    content = item_json(item).encode()
    head = '{"v":2,"type":"item","size":%d}' % len(content)
    payload = container(head, content)
    blob = encrypt_stored(payload)
    return {
        "name": name,
        "item": item,
        "itemJson": content.decode(),
        "headJson": head,
        "payloadHex": payload.hex(),
        "blobSha256": hashlib.sha256(blob).hexdigest(),
        "blobHex": blob.hex(),
    }


def bundle_vector(name, item, descriptors):
    fields = []
    for f in item["fields"]:
        if "file" in f:
            fields.append({"label": f["label"], "kind": f["kind"], "file": f["file"], "size": f["contentLength"]})
        else:
            fields.append(f)
    planned = {"name": item["name"], "fields": fields}
    item_bytes = item_json(planned).encode()
    summary_name = item["name"] + ".txt"
    entries = [("onesafe-item.json", item_bytes, False), (summary_name, summary(planned).encode(), False)]
    entries += [(f["file"], pattern(f["contentLength"]), descriptors) for f in item["fields"] if "file" in f]
    archive = zip_bundle(entries)
    file_name = item["name"] + ".zip"
    head = '{"v":2,"type":"file","name":%s,"mime":"application/zip","size":%d,"itemBundle":true}' % (js(file_name), len(archive))
    payload = container(head, archive)
    blob = encrypt_stored(payload)
    return {
        "name": name,
        "dataDescriptors": descriptors,
        "item": item,
        "attachmentPattern": "byte[j] = j % 251, contentLength bytes",
        "entries": [e[0] for e in entries],
        "itemJson": item_bytes.decode(),
        "summary": summary(planned),
        "fileName": file_name,
        "zipLength": len(archive),
        "zipSha256": hashlib.sha256(archive).hexdigest(),
        "headJson": head,
        "payloadSha256": hashlib.sha256(payload).hexdigest(),
        "blobLength": len(blob),
        "blobSha256": hashlib.sha256(blob).hexdigest(),
    }


def small_bundle(entries):
    return zip_bundle([(n, d, False) for n, d in entries])


def bundle_negatives():
    """Zips any generic tool accepts, that the bundle reader must refuse (`bad_bundle`)."""
    json_ok = item_json({"name": "x", "fields": [{"label": "a", "kind": "file", "file": "a.bin", "size": 1}]}).encode()
    txt = b"x\n\n"
    good = [("onesafe-item.json", json_ok), ("x.txt", txt), ("a.bin", b"A")]

    def rename(name):
        return [good[0], good[1], (name, b"A")]

    cases = []
    for label, name in [("traversal", "../a.bin"), ("absolute", "/a.bin"), ("backslash", "..\\a.bin"),
                        ("drive", "C:a.bin"), ("device", "con.bin"), ("hidden", ".a.bin"), ("bidi", "a‮nib.exe")]:
        cases.append({"name": "zn-name-" + label, "zipHex": small_bundle(rename(name)).hex()})
    cases.append({"name": "zn-duplicate-case", "zipHex": small_bundle([good[0], ("x.txt", txt), ("X.TXT", b"A")]).hex()})
    base = small_bundle(good)
    cases.append({"name": "zn-trailing-byte", "zipHex": (base + b"\x00").hex()})
    cases.append({"name": "zn-truncated", "zipHex": base[:-1].hex()})
    deflated = bytearray(base)
    deflated[8] = 8  # local header method of the first entry
    cases.append({"name": "zn-method-deflate", "zipHex": bytes(deflated).hex()})
    encrypted = bytearray(base)
    encrypted[6] |= 1  # local header "encrypted" flag of the first entry
    cases.append({"name": "zn-encrypted-flag", "zipHex": bytes(encrypted).hex()})
    bad_crc = bytearray(base)
    bad_crc[14] ^= 1  # local header CRC-32 of the first entry
    cases.append({"name": "zn-crc-mismatch", "zipHex": bytes(bad_crc).hex()})
    inflated = bytearray(base)
    struct.pack_into("<II", inflated, 18, 0x7FFFFFFF, 0x7FFFFFFF)  # sizes larger than the archive
    cases.append({"name": "zn-size-over-archive", "zipHex": bytes(inflated).hex()})
    cases.append({"name": "zn-json-not-first", "zipHex": small_bundle([good[1], good[0], good[2]]).hex()})
    cases.append({"name": "zn-missing-attachment", "zipHex": small_bundle(good[:2]).hex()})
    cases.append({"name": "zn-extra-entry", "zipHex": small_bundle(good + [("b.bin", b"B")]).hex()})
    cases.append({"name": "zn-size-mismatch", "zipHex": small_bundle([good[0], good[1], ("a.bin", b"AB")]).hex()})
    return {"good": {"name": "zp-minimal", "zipHex": base.hex()}, "negative": cases}


HEADS = [
    ('{"v":2,"type":"item","size":5}', "item"),
    ('{"v":2,"type":"file","name":"a.zip","mime":"application/zip","size":5,"itemBundle":true}', "itemBundle"),
    ('{"v":2,"type":"file","name":"a.zip","mime":"application/zip","size":5,"itemBundle":false}', "file"),
    ('{"v":2,"type":"file","name":"a.zip","mime":"application/zip","size":5,"itemBundle":"true"}', "bad_container"),
    ('{"v":2,"type":"file","name":"a.zip","mime":"application/zip","size":5,"itemBundle":1}', "bad_container"),
    ('{"v":2,"type":"video","size":5}', "unsupported_type"),
    ('{"v":2,"type":"","size":5}', "unsupported_type"),
    ('{"v":2,"type":"Item","size":5}', "unsupported_type"),
    ('{"v":2,"type":5,"size":5}', "bad_container"),
    ('{"v":2,"size":5}', "bad_container"),
    ('{"v":3,"type":"video","size":5}', "bad_container"),
    ('{"v":2,"type":"video","size":-1}', "bad_container"),
]

ITEM_DECODE = [
    ('{"v":1,"name":"n","fields":[]}', "ok"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"text","value":"v"}]}', "ok"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"text","value":"v","secret":true,"extra":{"a":[1]}}],"future":[]}', "ok"),
    ('{"v":1,"name":"a","name":"n","fields":[]}', "ok"),
    ('{"v":1,"name":"n","icon":"iVBORw0KGgo=","fields":[]}', "ok"),
    ('{"v":2,"name":"n","fields":[]}', "bad_container"),
    ('{"name":"n","fields":[]}', "bad_container"),
    ('{"v":1,"name":1,"fields":[]}', "bad_container"),
    ('{"v":1,"name":"n","fields":{}}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"kind":"text","value":"v"}]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"label":"l","value":"v"}]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"text","value":1}]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"text","value":"v","secret":"true"}]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"file","value":"v"}]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[{"label":"l","kind":"file","file":"a.bin","size":1}]}', "bad_container"),
    ('{"v":1,"name":"n","icon":"not base64!","fields":[]}', "bad_container"),
    ('{"v":1,"name":"n","icon":1,"fields":[]}', "bad_container"),
    ('{"v":1,"name":"n","fields":[],}', "bad_container"),
    ('[{"v":1,"name":"n","fields":[]}]', "bad_container"),
    ('{"v":1,"name":"n","fields":["x"]}', "bad_container"),
]


def main():
    check_share_v2()
    vectors = {
        "format": "share-v2-item",
        "vectorsVersion": 1,
        "spec": "AMENDMENT-item.md",
        "inputs": {
            "source": "share-v2.json inputs",
            "k1": INPUTS["k1"],
            "k2": INPUTS["k2"],
            "shareId": SHARE_ID,
            "recipient": RECIPIENT,
            "salt": SALT.hex(),
            "mode": 0,
        },
        "items": [item_vector("i-basic", ITEM_BASIC), item_vector("i-escapes-icon", ITEM_ESCAPES)],
        "bundles": [bundle_vector("b-classic", BUNDLE_ITEM, False), bundle_vector("b-streamed", BUNDLE_ITEM, True)],
        "heads": [{"headJson": h, "result": r} for h, r in HEADS],
        "itemDecode": [{"json": j, "result": r} for j, r in ITEM_DECODE],
        "bundleReader": bundle_negatives(),
    }
    json.dump(vectors, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
