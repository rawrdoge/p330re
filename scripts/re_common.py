#!/usr/bin/env python3
"""Shared native-stdlib helpers. No numpy, no third-party deps in the spine itself."""
from __future__ import annotations
import hashlib, json, struct, subprocess, sys, time
from pathlib import Path

PIN_ENC_SHA = "97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3"
PIN_CAND_SHA = "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518"
PIN_SIZE = 81264928
HEADER_SIZE = 32
BLOCK_SIZE = 65536
RECORD_SIZE = 256
T1_RECORD = 6911
T1_FILE_OFF = HEADER_SIZE + T1_RECORD * RECORD_SIZE  # 0x1AFF20

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def jload(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def jwrite(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")

def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def check(cid, desc, passed, measured, expected, note=None):
    c = {"id": cid, "desc": desc, "passed": bool(passed),
         "measured": measured, "expected": expected}
    if note:
        c["note"] = note
    return c

def group_result(name, checks, status=None, measured=None, evidence_files=None):
    failures = sum(1 for c in checks if not c["passed"])
    if status is None:
        status = "PASS" if failures == 0 else "FAIL"
    return {"group": name, "status": status, "executed": status not in ("NOT_RUN", "BLOCKED"),
            "checks": checks, "check_count": len(checks), "failures": failures,
            "measured": measured or {}, "evidence_files": evidence_files or []}

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """C-speed whole-buffer XOR via big ints. Equal lengths required."""
    if len(a) != len(b):
        raise ValueError("xor_bytes length mismatch")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")

_TBL_CACHE = {}
def xor_const(buf: bytes, delta: int) -> bytes:
    t = _TBL_CACHE.get(delta)
    if t is None:
        t = bytes(i ^ delta for i in range(256))
        _TBL_CACHE[delta] = t
    return buf.translate(t)

def run_cmd(argv, timeout, log_path=None, cwd=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = -99, "", "TIMEOUT after %ss" % timeout
    except FileNotFoundError as e:
        rc, out, err = -98, "", str(e)
    if log_path:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("argv: %r\nrc: %s\n--- stdout ---\n%s\n--- stderr ---\n%s\n" % (argv, rc, out, err))
    return rc, out, err

def parse_elf32(buf: bytes, base: int):
    """Native ELF32 LE header + phdr parse with bounds guards. Returns dict or raises."""
    if buf[base:base + 4] != b"\x7fELF":
        raise ValueError("no ELF magic at 0x%X" % base)
    ident = buf[base:base + 16]
    if ident[4] != 1 or ident[5] != 1:
        raise ValueError("not ELF32 LE at 0x%X" % base)
    (etype, machine, version, entry, phoff, shoff, flags,
     ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", buf, base + 16)
    if phentsize not in (0, 32) or phnum > 256:
        raise ValueError("implausible phdr table at 0x%X (phentsize=%d phnum=%d)" % (base, phentsize, phnum))
    phdrs = []
    for i in range(phnum):
        o = base + phoff + i * phentsize
        if o + 32 > len(buf):
            raise ValueError("phdr %d out of bounds at 0x%X" % (i, base))
        t, off, va, pa, fsz, msz, fl, al = struct.unpack_from("<IIIIIIII", buf, o)
        phdrs.append({"idx": i, "file_off_of_phdr": o, "p_type": t, "p_offset": off,
                      "p_vaddr": va, "p_paddr": pa, "p_filesz": fsz, "p_memsz": msz,
                      "p_flags": fl, "p_align": al})
    return {"base": base, "e_type": etype, "e_machine": machine, "e_entry": entry,
            "e_phoff": phoff, "e_shoff": shoff, "e_phnum": phnum, "e_shnum": shnum,
            "phdrs": phdrs}

def valid_elf32_mips(buf: bytes, o: int) -> bool:
    if o + 52 > len(buf) or buf[o:o + 4] != b"\x7fELF":
        return False
    if buf[o + 4] != 1 or buf[o + 5] != 1 or buf[o + 6] != 1:
        return False
    etype, machine, version = struct.unpack_from("<HHI", buf, o + 16)
    return etype in (1, 2, 3) and machine == 8 and version == 1