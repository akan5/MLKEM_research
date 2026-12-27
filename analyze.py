#!/usr/bin/env python3
"""analyze.py: search the MLKEM_research memory dumps for ML-KEM-768 key residue.

For every run in runs/ (see run_prototype.sh) the script takes the reference
dk.bin and ss.bin and searches every dump core_t<seconds> for their fragments.

Targets (ML-KEM-768 decapsulation key layout per FIPS 203: dk_PKE || ek || H(ek) || z):
  dkpke   1152 bytes, ByteEncode12(s^): 72 blocks of 16 bytes;
  z       32 bytes (implicit-rejection value): 4 blocks of 8 bytes;
  ss      32 bytes (shared secret): 4 blocks of 8 bytes;
  shat16  s^ in unpacked form, int16 little-endian, coefficients in [0, q):
          96 blocks of 16 bytes (8 coefficients). This is exploratory: the internal
          representation depends on the implementation (another range or Montgomery form).
The public part ek is not searched: it is not secret and is in memory anyway.

share = fraction of blocks found at least once in the dump; full = whether the
object is present in one piece. A chance match of an 8-byte block in a dump of a
few megabytes has probability of order 2^-40 and can be neglected.

Usage: python3 analyze.py [runs_dir] [results.csv]
Defaults: runs and runs/results.csv.
"""
import csv
import os
import re
import sys

DK_LEN = 2400
DKPKE_LEN = 1152
Q = 3329


def blocks(data, size):
    return [data[i:i + size] for i in range(0, len(data) - size + 1, size)]


def share(dump, blks):
    found = sum(1 for b in blks if b in dump)
    return found / len(blks) if blks else 0.0


def byte_decode12(data):
    """ByteDecode12 from FIPS 203: 3 bytes -> 2 coefficients of 12 bits."""
    out = []
    for i in range(0, len(data), 3):
        b0, b1, b2 = data[i], data[i + 1], data[i + 2]
        out.append(b0 | ((b1 & 0x0F) << 8))
        out.append((b1 >> 4) | (b2 << 4))
    return out


def int16_le(coeffs):
    return b"".join(int(c).to_bytes(2, "little", signed=True) for c in coeffs)


def analyze_run(run_dir):
    dk = open(os.path.join(run_dir, "dk.bin"), "rb").read()
    ss = open(os.path.join(run_dir, "ss.bin"), "rb").read()
    if len(dk) != DK_LEN:
        raise ValueError(f"{run_dir}: dk.bin has {len(dk)} bytes, expected {DK_LEN}")
    dkpke, z = dk[:DKPKE_LEN], dk[-32:]
    coeffs = byte_decode12(dkpke)
    if max(coeffs) >= Q:
        raise ValueError(f"{run_dir}: coefficient outside [0, q), is dk.bin corrupted?")
    targets = {
        "dkpke": (dkpke, blocks(dkpke, 16)),
        "z": (z, blocks(z, 8)),
        "ss": (ss, blocks(ss, 8)),
        "shat16": (None, blocks(int16_le(coeffs), 16)),
    }
    rows = []
    for name in sorted(os.listdir(run_dir)):
        m = re.fullmatch(r"core_t(\d+)", name)
        if not m:
            continue
        dump = open(os.path.join(run_dir, name), "rb").read()
        row = {"t_s": int(m.group(1)), "dump_bytes": len(dump)}
        for key, (whole, blks) in targets.items():
            row[f"{key}_share"] = round(share(dump, blks), 4)
            if whole is not None:
                row[f"{key}_full"] = int(whole in dump)
        rows.append(row)
    return rows


FIELDS = ["mode", "run", "t_s", "dump_bytes",
          "dkpke_share", "dkpke_full", "z_share", "z_full",
          "ss_share", "ss_full", "shat16_share"]


def main():
    runs = sys.argv[1] if len(sys.argv) > 1 else "runs"
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(runs, "results.csv")
    n_rows = 0
    skipped = []
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for mode in ("zero", "nozero"):
            mdir = os.path.join(runs, mode)
            if not os.path.isdir(mdir):
                continue
            for run in sorted(os.listdir(mdir)):
                rdir = os.path.join(mdir, run)
                try:
                    rows = analyze_run(rdir)
                except (OSError, ValueError) as e:
                    skipped.append(f"{mode}/{run}: {e}")
                    continue
                for row in rows:
                    w.writerow({"mode": mode, "run": run, **row})
                    n_rows += 1
    print(f"Wrote {n_rows} rows to {out}")
    for s in skipped:
        print(f"Skipped {s}", file=sys.stderr)


if __name__ == "__main__":
    main()
