#!/usr/bin/env python3
"""summarize.py: per-cell summary of MLKEM_research results.

Reads runs/results.csv (see analyze.py) and, for every cell of the design
(mode zero or nozero, dump time), computes:
  n           number of dumps;
  dkpke_any   share of dumps with at least one block of the encoded s^,
              with a 95% Wilson interval;
  dkpke_mean  mean share of s^ blocks found, with a 95% bootstrap interval;
  z_full      share of dumps where z is found whole (Wilson);
  ss_any      share of dumps with any part of the shared secret (Wilson);
  shat16_any  share of dumps with unpacked s^ (exploratory, Wilson).

The Wilson interval is valid for zero counts as well: 0 of 100 gives an upper
bound of about 3.7%, not zero. The bootstrap uses a fixed seed, so the summary
is bit-for-bit identical for the same results.csv.

Usage: python3 summarize.py [results.csv] [output_dir]
Output: summary.csv and summary.md (Markdown table) in the output directory.
"""
import csv
import math
import os
import random
import sys
from collections import defaultdict

Z95 = 1.959963984540054
BOOT = 10000
SEED = 20261225


def wilson(k, n, z=Z95):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return p, max(0.0, centre - half), min(1.0, centre + half)


def bootstrap_mean(values, rng, b=BOOT):
    n = len(values)
    if n == 0:
        return (float("nan"),) * 3
    mean = sum(values) / n
    means = sorted(sum(rng.choice(values) for _ in range(n)) / n for _ in range(b))
    return mean, means[int(0.025 * b)], means[int(0.975 * b) - 1]


def pct(x):
    return "n/a" if math.isnan(x) else f"{100 * x:.1f}"


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join("runs", "results.csv")
    outdir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(src) or "."
    cells = defaultdict(list)
    with open(src, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            cells[(row["mode"], int(row["t_s"]))].append(row)

    rng = random.Random(SEED)
    order = sorted(cells, key=lambda k: (k[0] != "zero", k[1]))
    out_rows = []
    for mode, t in order:
        rows = cells[(mode, t)]
        n = len(rows)
        dk_shares = [float(r["dkpke_share"]) for r in rows]
        res = {"mode": mode, "t_s": t, "n": n}
        for name, k in (
            ("dkpke_any", sum(1 for s in dk_shares if s > 0)),
            ("z_full", sum(int(r["z_full"]) for r in rows)),
            ("ss_any", sum(1 for r in rows if float(r["ss_share"]) > 0)),
            ("shat16_any", sum(1 for r in rows if float(r["shat16_share"]) > 0)),
        ):
            p, lo, hi = wilson(k, n)
            res.update({f"{name}_k": k, name: p, f"{name}_lo": lo, f"{name}_hi": hi})
        m, lo, hi = bootstrap_mean(dk_shares, rng)
        res.update({"dkpke_mean": m, "dkpke_mean_lo": lo, "dkpke_mean_hi": hi})
        out_rows.append(res)

    os.makedirs(outdir, exist_ok=True)
    fields = list(out_rows[0].keys()) if out_rows else []
    with open(os.path.join(outdir, "summary.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in out_rows:
            w.writerow({k: (round(v, 6) if isinstance(v, float) else v) for k, v in r.items()})

    lines = [
        "| Mode | Dump time, s | n | Encoded ŝ found, % [95% CI] | Mean share of ŝ, % [95% CI] "
        "| z found whole, % [95% CI] | Shared secret found, % [95% CI] | Unpacked ŝ found, % [95% CI] |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in out_rows:
        def ci(name):
            return f"{pct(r[name])} [{pct(r[name + '_lo'])}; {pct(r[name + '_hi'])}]"
        lines.append(
            f"| {r['mode']} | {r['t_s']} | {r['n']} | {ci('dkpke_any')} | "
            f"{pct(r['dkpke_mean'])} [{pct(r['dkpke_mean_lo'])}; {pct(r['dkpke_mean_hi'])}] | "
            f"{ci('z_full')} | {ci('ss_any')} | {ci('shat16_any')} |"
        )
    md = "\n".join(lines) + "\n"
    with open(os.path.join(outdir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md, end="")


if __name__ == "__main__":
    main()
