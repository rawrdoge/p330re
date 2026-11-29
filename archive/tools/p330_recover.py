#!/usr/bin/env python3
"""Reconstruct a plaintext candidate from a Nikon COOLPIX P330 firmware dump.

Requires Python 3.9+ and NumPy. This is an experimental, reproducible
cryptanalysis pipeline, not a claim that every byte has been independently
validated or that the result is directly bootable.

Usage:
  python p330_recover.py p330_unmodified_firmware.bin p330_plaintext_candidate.bin

The input is expected to be the exact uploaded P330 dump whose SHA-256 is
pinned below. Use --allow-different-input only when intentionally adapting
this analysis to another acquisition.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Tuple

import numpy as np

EXPECTED_SOURCE_SHA256 = "97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3"
HEADER_SIZE = 32
RECORD_SIZE = 256
BLOCK_SIZE = 65536
T1_RECORD = 6911
T2_MIN_MODE_COUNT = 180  # >= 180 of 256 bytes agree

# These are exact byte strings independently located in the uploaded dump.
# Offsets are absolute offsets in the original file, including its 32-byte header.
ANCHORS = {
    0x000A897C: b"Copyright (c) 1996-2001 Express Logic Inc.",
    0x00137236: b"OsServicesThreadX",
    0x014B8590: b"Ver.0A.06.00.0E",
    0x00C0DF21: b"Nikon/NextGen/Release/CW_N11/Os/OsServices",
    0x00C10829: b"Nikon/NextGen/Release/CW_N11/Os/OsServices",
    0x00C69041: b"Nikon/NextGen/Release/CW_N11/Os/OsServices",
    0x00C7234D: b"Nikon/NextGen/Release/CW_N11/Os/OsServices",
}

# Six anchors used to align the per-block-residue byte histograms.
# Residue 198 has an independently verified direct string anchor but its
# aggregate histogram has a profile outlier, so it is excluded from consensus
# and set from that direct anchor afterward.
PROFILE_ANCHOR_OFFSETS = (0x000A897C, 0x00137236, 0x014B8590,
                          0x00C0DF21, 0x00C10829, 0x00C7234D)
DIRECT_OVERRIDE_OFFSETS = (0x00C69041,)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fwht(values: np.ndarray) -> np.ndarray:
    """Unnormalised 256-point Walsh-Hadamard transform."""
    a = np.asarray(values, dtype=np.float64).copy()
    h = 1
    while h < a.size:
        for start in range(0, a.size, 2 * h):
            left = a[start:start + h].copy()
            right = a[start + h:start + 2 * h].copy()
            a[start:start + h] = left + right
            a[start + h:start + 2 * h] = left - right
        h *= 2
    return a


def derive_t1(raw: np.memmap) -> np.ndarray:
    payload_len = len(raw) - HEADER_SIZE
    record_count = payload_len // RECORD_SIZE
    start = HEADER_SIZE + T1_RECORD * RECORD_SIZE
    if T1_RECORD >= record_count:
        raise ValueError("T1 table record lies outside firmware payload")
    t1 = np.asarray(raw[start:start + RECORD_SIZE], dtype=np.uint8).copy()
    if np.unique(t1).size != 256:
        raise ValueError("Record 6911 is not a 256-byte permutation in this input")
    return t1


def derive_t2(raw: np.memmap, t1: np.ndarray) -> Tuple[np.ndarray, dict]:
    """Recover adjacent-record XOR deltas from strong same-block majorities."""
    payload_len = len(raw) - HEADER_SIZE
    complete_blocks = payload_len // BLOCK_SIZE
    row_ids = np.repeat(np.arange(255, dtype=np.int32), RECORD_SIZE)
    observations = [[] for _ in range(255)]
    accepted = 0

    for block_index in range(complete_blocks):
        start = HEADER_SIZE + block_index * BLOCK_SIZE
        rows = np.asarray(raw[start:start + BLOCK_SIZE], dtype=np.uint8).reshape(256, 256)
        rows = rows ^ t1[None, :]
        deltas = rows[:-1] ^ rows[1:]
        packed = row_ids * 256 + deltas.reshape(-1).astype(np.int32)
        counts = np.bincount(packed, minlength=255 * 256).reshape(255, 256)
        modes = counts.argmax(axis=1)
        supports = counts.max(axis=1)
        good = np.flatnonzero(supports >= T2_MIN_MODE_COUNT)
        for j in good:
            observations[int(j)].append(int(modes[j]))
        accepted += int(good.size)

    edge_delta = np.zeros(255, dtype=np.uint8)
    support_counts = []
    for j, values in enumerate(observations):
        if not values:
            raise ValueError(f"No strong T2 observations for record residue {j}")
        counts = Counter(values)
        edge_delta[j] = counts.most_common(1)[0][0]
        support_counts.append(len(values))

    # Gauge choice: T2[0]=0. The absolute global XOR constant is absorbed by S.
    t2 = np.zeros(256, dtype=np.uint8)
    for j in range(255):
        t2[j + 1] = t2[j] ^ edge_delta[j]

    agreement = 0
    for j, values in enumerate(observations):
        expected = int(t2[j] ^ t2[j + 1])
        agreement += sum(v == expected for v in values)
    diagnostics = {
        "threshold": T2_MIN_MODE_COUNT,
        "accepted_majority_observations": accepted,
        "per_residue_observation_min": min(support_counts),
        "per_residue_observation_max": max(support_counts),
        "matching_observations": agreement,
        "matching_fraction": agreement / accepted if accepted else 0.0,
    }
    return t2, diagnostics


def anchor_mask(raw: np.memmap, t1: np.ndarray, t2: np.ndarray,
                offset: int, plaintext: bytes) -> Tuple[int, int, int]:
    """Return (block residue, S mask, record residue) after checking all bytes."""
    if offset < HEADER_SIZE or offset + len(plaintext) > len(raw):
        raise ValueError(f"Anchor {offset:#x} lies outside payload")
    rel = offset - HEADER_SIZE
    record_index, phi = divmod(rel, RECORD_SIZE)
    block_index, record_residue = divmod(record_index, 256)
    if phi + len(plaintext) > RECORD_SIZE:
        raise ValueError(f"Anchor {offset:#x} crosses a 256-byte record boundary")
    c = np.asarray(raw[offset:offset + len(plaintext)], dtype=np.uint8)
    p = np.frombuffer(plaintext, dtype=np.uint8)
    q = c ^ t1[phi:phi + len(plaintext)] ^ p
    if np.unique(q).size != 1:
        raise ValueError(f"Known-plaintext anchor does not produce a constant mask at {offset:#x}")
    s_value = int(q[0]) ^ int(t2[record_residue])
    return block_index % 256, s_value, record_residue


def derive_s(raw: np.memmap, t1: np.ndarray, t2: np.ndarray) -> Tuple[np.ndarray, dict]:
    """Align per-residue plaintext histograms and pin their XOR gauge by strings."""
    payload_len = len(raw) - HEADER_SIZE
    complete_blocks = payload_len // BLOCK_SIZE
    hist = np.zeros((256, 256), dtype=np.float64)
    block_counts = np.zeros(256, dtype=np.int32)

    for block_index in range(complete_blocks):
        start = HEADER_SIZE + block_index * BLOCK_SIZE
        rows = np.asarray(raw[start:start + BLOCK_SIZE], dtype=np.uint8).reshape(256, 256)
        q = rows ^ t1[None, :] ^ t2[:, None]
        hist[block_index % 256] += np.bincount(q.reshape(-1), minlength=256)
        block_counts[block_index % 256] += 1

    if np.any(block_counts == 0):
        raise ValueError("Some block residues have no complete block to profile")

    probabilities = hist / hist.sum(axis=1, keepdims=True)
    centered = probabilities - probabilities.mean(axis=1, keepdims=True)
    norms = np.linalg.norm(centered, axis=1, keepdims=True)
    if np.any(norms == 0):
        raise ValueError("Degenerate histogram encountered")
    transformed = np.asarray([fwht(row / norm) for row, norm in zip(centered, norms)])

    anchor_masks: Dict[int, int] = {}
    anchor_records: Dict[str, dict] = {}
    for offset in PROFILE_ANCHOR_OFFSETS:
        residue, mask, record_residue = anchor_mask(raw, t1, t2, offset, ANCHORS[offset])
        if residue in anchor_masks and anchor_masks[residue] != mask:
            raise ValueError(f"Conflicting profile anchors for block residue {residue}")
        anchor_masks[residue] = mask
        anchor_records[hex(offset)] = {
            "text": ANCHORS[offset].decode("ascii"),
            "block_residue": residue,
            "record_residue": record_residue,
            "S": mask,
        }

    masks = np.zeros(256, dtype=np.uint8)
    for residue, value in anchor_masks.items():
        masks[residue] = value

    anchor_indices = sorted(anchor_masks)
    candidate_values = np.arange(256, dtype=np.uint16)
    confidence = {}
    for residue in range(256):
        if residue in anchor_masks:
            continue
        scores = np.zeros(256, dtype=np.float64)
        per_anchor = []
        for anchor_residue in anchor_indices:
            corr = fwht(transformed[anchor_residue] * transformed[residue]) / 256.0
            anchor_mask_value = anchor_masks[anchor_residue]
            scores[anchor_mask_value ^ candidate_values] += corr
            order = np.argsort(corr)
            best = int(order[-1])
            per_anchor.append({
                "anchor_residue": anchor_residue,
                "predicted_S": anchor_mask_value ^ best,
                "margin": float(corr[best] - corr[order[-2]]),
            })
        order = np.argsort(scores)
        selected = int(order[-1])
        masks[residue] = selected
        confidence[str(residue)] = {
            "S": selected,
            "combined_score_margin": float(scores[selected] - scores[order[-2]]),
            "anchor_predictions": per_anchor,
        }

    override_records = {}
    for offset in DIRECT_OVERRIDE_OFFSETS:
        residue, mask, record_residue = anchor_mask(raw, t1, t2, offset, ANCHORS[offset])
        old = int(masks[residue])
        masks[residue] = mask
        override_records[hex(offset)] = {
            "text": ANCHORS[offset].decode("ascii"),
            "block_residue": residue,
            "record_residue": record_residue,
            "histogram_value_replaced": old,
            "direct_plaintext_S": mask,
        }

    diagnostics = {
        "profile_anchor_masks": anchor_records,
        "direct_plaintext_overrides": override_records,
        "block_counts_by_residue_min": int(block_counts.min()),
        "block_counts_by_residue_max": int(block_counts.max()),
        "profile_anchor_residues": anchor_indices,
        "residue_198_note": "Histogram alignment is an outlier for this residue; direct full-path known plaintext sets its mask.",
        "confidence": confidence,
    }
    return masks, diagnostics


def validate_anchors(raw: np.memmap, t1: np.ndarray, t2: np.ndarray,
                     masks: np.ndarray) -> dict:
    checks = {}
    for offset, plaintext in ANCHORS.items():
        rel = offset - HEADER_SIZE
        record_index, phi = divmod(rel, RECORD_SIZE)
        block_index, record_residue = divmod(record_index, 256)
        data = np.asarray(raw[offset:offset + len(plaintext)], dtype=np.uint8)
        decrypted = data ^ t1[phi:phi + len(plaintext)] ^ t2[record_residue] ^ masks[block_index % 256]
        actual = bytes(decrypted)
        checks[hex(offset)] = {
            "expected": plaintext.decode("ascii"),
            "actual": actual.decode("ascii", errors="replace"),
            "match": actual == plaintext,
        }
        if actual != plaintext:
            raise ValueError(f"Known plaintext validation failed at {offset:#x}")
    return checks


def write_candidate(raw: np.memmap, output: Path, t1: np.ndarray,
                    t2: np.ndarray, masks: np.ndarray) -> None:
    payload_len = len(raw) - HEADER_SIZE
    with output.open("wb") as f:
        f.write(bytes(raw[:HEADER_SIZE]))
        f.truncate(HEADER_SIZE + payload_len)
    destination = np.memmap(output, dtype=np.uint8, mode="r+",
                            offset=HEADER_SIZE, shape=(payload_len,))
    complete_blocks = (payload_len + BLOCK_SIZE - 1) // BLOCK_SIZE
    for block_index in range(complete_blocks):
        start = block_index * BLOCK_SIZE
        end = min(start + BLOCK_SIZE, payload_len)
        count = end - start
        rows = np.asarray(raw[HEADER_SIZE + start:HEADER_SIZE + end], dtype=np.uint8).reshape(-1, 256)
        decrypted = rows ^ t1[None, :] ^ t2[:len(rows), None] ^ masks[block_index % 256]
        destination[start:end] = decrypted.reshape(-1)
    destination.flush()
    del destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="original P330 firmware dump")
    parser.add_argument("output", type=Path, help="plaintext-candidate output file")
    parser.add_argument("--allow-different-input", action="store_true",
                        help="skip the pinned source SHA-256 check (not recommended)")
    parser.add_argument("--manifest", type=Path, default=None,
                        help="manifest path (default: OUTPUT.manifest.json)")
    parser.add_argument("--keys", type=Path, default=None,
                        help="optional .npz path for derived T1/T2/S arrays")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input file does not exist: {args.input}")
    if args.input.resolve() == args.output.resolve():
        parser.error("output must not overwrite the source firmware")

    source_hash = sha256_file(args.input)
    if not args.allow_different_input and source_hash != EXPECTED_SOURCE_SHA256:
        raise ValueError("Input SHA-256 differs from the analysed dump; use --allow-different-input only intentionally")

    raw = np.memmap(args.input, dtype=np.uint8, mode="r")
    if len(raw) <= HEADER_SIZE or (len(raw) - HEADER_SIZE) % RECORD_SIZE:
        raise ValueError("Input length does not match 32-byte header + 256-byte record grid")
    header = bytes(raw[:HEADER_SIZE])
    if not header.startswith(b"P330"):
        raise ValueError("Unexpected camera header: expected P330")

    print(f"Source size: {len(raw):,} bytes; SHA-256 {source_hash}")
    print("Deriving T1 from payload record 6911 ...", flush=True)
    t1 = derive_t1(raw)
    print("Deriving T2 from adjacent-record majority deltas ...", flush=True)
    t2, t2_diag = derive_t2(raw, t1)
    print(f"T2: {t2_diag['accepted_majority_observations']:,} observations; "
          f"{t2_diag['matching_fraction']:.2%} agree with recovered deltas", flush=True)
    print("Deriving per-block-residue mask S from histogram alignment ...", flush=True)
    masks, s_diag = derive_s(raw, t1, t2)
    checks = validate_anchors(raw, t1, t2, masks)
    print(f"Validated {sum(v['match'] for v in checks.values())}/{len(checks)} long-string anchors", flush=True)

    write_candidate(raw, args.output, t1, t2, masks)
    output_hash = sha256_file(args.output)
    manifest_path = args.manifest or Path(str(args.output) + ".manifest.json")
    manifest = {
        "classification": "experimental plaintext candidate; not byte-exact- or boot-validated",
        "source": {"path_basename": args.input.name, "size": len(raw), "sha256": source_hash},
        "output": {"path_basename": args.output.name, "size": args.output.stat().st_size, "sha256": output_hash},
        "container": {"header_size": HEADER_SIZE, "header_hex": header.hex(), "header_preserved": True},
        "cipher_model": "P[i] = C[i] XOR T1[phi] XOR T2[record_residue] XOR S[block_residue]",
        "indexing": {
            "phi": "payload_offset mod 256",
            "record_residue": "(payload_offset // 256) mod 256",
            "block_residue": "(payload_offset // 65536) mod 256",
            "t1_source_record": T1_RECORD,
            "t2_gauge": "T2[0]=0; absolute XOR gauge is absorbed into S",
        },
        "t2_diagnostics": t2_diag,
        "s_diagnostics": s_diag,
        "known_plaintext_checks": checks,
        "limitations": [
            "Histogram alignment is a profile-based estimate, not an independent key oracle.",
            "One block residue is set from direct known plaintext because its histogram alignment is an outlier.",
            "Not every decrypted byte has been independently validated.",
            "Camera-side integrity checks, ROM handoff, load mapping, and hardware/emulator boot remain untested.",
            "This file preserves the 32-byte container header and is not asserted to be a directly bootable ELF or flash image.",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if args.keys:
        np.savez_compressed(args.keys, T1_eff=t1, T2_relative=t2, S=masks)

    print(f"Candidate: {args.output} ({args.output.stat().st_size:,} bytes)")
    print(f"Candidate SHA-256: {output_hash}")
    print(f"Manifest: {manifest_path}")
    if args.keys:
        print(f"Derived masks: {args.keys}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
