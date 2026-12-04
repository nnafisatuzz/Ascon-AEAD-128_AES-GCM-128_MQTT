"""
analyze_benchmark.py - statistics, tables and charts for crypto_benchmark.ino

Usage:
    pip install pandas numpy scipy matplotlib openpyxl
    python analyze_benchmark.py benchmark_run1.txt [more_runs.txt ...] --out results

Outputs (in --out folder):
    timing_summary.csv     n, mean, SD, 95% CI, median, P95, min, max, IQR outliers, throughput
    comparisons.csv        Welch t-test (two-tailed) + Mann-Whitney U, Holm-adjusted p, Hedges' g, speed ratio
    regression.csv         time = b0 + b1 * payload_bytes  (slope in microseconds per byte, R^2)
    keysetup_summary.csv   key setup time per algorithm
    memory.csv             context size and stack usage per algorithm
    environment.csv        board / core / run information
    results.xlsx           all tables in one workbook (if openpyxl is installed)
    fig_encryption_time.png, fig_decryption_time.png, fig_throughput.png, fig_boxplot_<size>B.png
    report.md              ready-to-adapt summary sentences and tables for Chapter IV
"""
import argparse
import math
import os
import sys

import numpy as np
import pandas as pd
from scipy import stats

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ALPHA = 0.05
ALG_ORDER = ["ASCON128", "ASCON_AEAD128", "AESGCM_SW", "AESGCM_HW"]
ALG_LABEL = {
    "ASCON128": "ASCON-128 (v1.2)",
    "ASCON_AEAD128": "Ascon-AEAD128 (SP 800-232)",
    "AESGCM_SW": "AES-128-GCM (software AES)",
    "AESGCM_HW": "AES-128-GCM (hardware AES)",
}
# Fixed categorical order (validated palette: blue, orange, aqua) + distinct marker shapes,
# so identity never relies on color alone.
ALG_COLOR = {"ASCON128": "#2a78d6", "ASCON_AEAD128": "#7b4fc9", "AESGCM_SW": "#eb6834", "AESGCM_HW": "#1baf7a"}
ALG_MARKER = {"ASCON128": "o", "ASCON_AEAD128": "D", "AESGCM_SW": "s", "AESGCM_HW": "^"}
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"


# ----------------------------------------------------------------- parsing
import re

# Strict line formats. USB serial can occasionally corrupt or repeat a line;
# anything that does not match exactly is discarded and counted in data_quality.csv.
RE_ALG = r"(ASCON_AEAD128|ASCON128|AESGCM_SW|AESGCM_HW)"
RE_NUM = r"(\d+\.\d{4})"
RE_DATA = re.compile(rf"^DATA,{RE_ALG},(16|64|128|256|512|1024),(\d{{1,4}}),{RE_NUM},{RE_NUM},([01])$")
RE_KEY = re.compile(rf"^KEY,{RE_ALG},(\d{{1,4}}),{RE_NUM}$")
RE_MEM = re.compile(rf"^MEM,{RE_ALG},(\d+),(\d+),(\d+),(-?\d+)$")


def parse_logs(paths):
    data, keys, mem, env, quality = [], [], [], [], []
    for path in paths:
        run = os.path.splitext(os.path.basename(path))[0]
        seen_data, seen_key = {}, {}
        q = {"run": run, "data_lines_valid": 0, "data_lines_malformed": 0, "data_duplicates_removed": 0,
             "data_conflicting_keys_removed": 0, "key_lines_valid": 0, "key_lines_malformed": 0}
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip().replace("\x00", "")
                if line.startswith("DATA,"):
                    m = RE_DATA.match(line)
                    if not m:
                        q["data_lines_malformed"] += 1
                        continue
                    k = (m.group(1), int(m.group(2)), int(m.group(3)))
                    vals = (float(m.group(4)), float(m.group(5)), int(m.group(6)))
                    if k in seen_data:
                        if seen_data[k] is not None and seen_data[k] != vals:
                            seen_data[k] = None  # same message reported with different values: distrust both
                        else:
                            q["data_duplicates_removed"] += 1
                        continue
                    seen_data[k] = vals
                elif line.startswith("KEY,"):
                    m = RE_KEY.match(line)
                    if not m:
                        q["key_lines_malformed"] += 1
                        continue
                    k = (m.group(1), int(m.group(2)))
                    v = float(m.group(3))
                    if k in seen_key:
                        if seen_key[k] is not None and seen_key[k] != v:
                            seen_key[k] = None
                        continue
                    seen_key[k] = v
                elif line.startswith("MEM,"):
                    m = RE_MEM.match(line)
                    if m:
                        mem.append((run, m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))))
                elif line.startswith("ENV,"):
                    p = line.split(",")
                    if len(p) >= 3:
                        env.append((run, p[1], ",".join(p[2:])))
        for (alg, size, it), vals in seen_data.items():
            if vals is None:
                q["data_conflicting_keys_removed"] += 1
                continue
            data.append((run, alg, size, it, *vals))
        for (alg, it), v in seen_key.items():
            if v is not None:
                keys.append((run, alg, it, v))
        q["data_lines_valid"] = sum(1 for v in seen_data.values() if v is not None)
        q["key_lines_valid"] = sum(1 for v in seen_key.values() if v is not None)
        quality.append(q)
    data = pd.DataFrame(data, columns=["run", "alg", "payload_bytes", "iter", "enc_us", "dec_us", "ok"])
    keys = pd.DataFrame(keys, columns=["run", "alg", "iter", "keysetup_us"])
    mem = pd.DataFrame(mem, columns=["run", "alg", "context_bytes", "stack_used_bytes",
                                     "stack_baseline_bytes", "stack_crypto_bytes"])
    env = pd.DataFrame(env, columns=["run", "key", "value"])
    if data.empty:
        sys.exit("No DATA lines found. Is this the output of crypto_benchmark.ino?")
    return data, keys, mem, env, pd.DataFrame(quality)


# ----------------------------------------------------------------- statistics
def describe(x):
    x = np.asarray(x, dtype=float)
    n = len(x)
    mean = x.mean()
    sd = x.std(ddof=1) if n > 1 else float("nan")
    se = sd / math.sqrt(n) if n > 1 else float("nan")
    tcrit = stats.t.ppf(1 - ALPHA / 2, n - 1) if n > 1 else float("nan")
    q1, q3 = np.percentile(x, [25, 75])
    iqr = q3 - q1
    outliers = int(((x < q1 - 1.5 * iqr) | (x > q3 + 1.5 * iqr)).sum())
    return {
        "n": n, "mean_us": mean, "sd_us": sd, "se_us": se,
        "ci95_low_us": mean - tcrit * se, "ci95_high_us": mean + tcrit * se,
        "median_us": float(np.median(x)), "p95_us": float(np.percentile(x, 95)),
        "min_us": float(x.min()), "max_us": float(x.max()),
        "cv_percent": 100 * sd / mean if mean else float("nan"),
        "outliers_iqr": outliers,
    }


def hedges_g(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    na, nb = len(a), len(b)
    sp = math.sqrt(((na - 1) * a.var(ddof=1) + (nb - 1) * b.var(ddof=1)) / (na + nb - 2))
    if sp == 0:
        return float("nan")
    d = (a.mean() - b.mean()) / sp
    return d * (1 - 3 / (4 * (na + nb) - 9))


def welch(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    va, vb = a.var(ddof=1) / len(a), b.var(ddof=1) / len(b)
    t = (a.mean() - b.mean()) / math.sqrt(va + vb)
    df = (va + vb) ** 2 / (va ** 2 / (len(a) - 1) + vb ** 2 / (len(b) - 1))
    p = 2 * stats.t.sf(abs(t), df)
    return t, df, p


def holm(pvals):
    p = np.asarray(pvals, float)
    order = np.argsort(p)
    m = len(p)
    adj = np.empty(m)
    running = 0.0
    for rank, idx in enumerate(order):
        running = max(running, (m - rank) * p[idx])
        adj[idx] = min(1.0, running)
    return adj


def build_tables(data, keys):
    algs = [a for a in ALG_ORDER if a in data.alg.unique()] + \
           [a for a in data.alg.unique() if a not in ALG_ORDER]
    sizes = sorted(data.payload_bytes.unique())

    rows = []
    for alg in algs:
        for size in sizes:
            sub = data[(data.alg == alg) & (data.payload_bytes == size)]
            if sub.empty:
                continue
            for op, col in (("encrypt", "enc_us"), ("decrypt", "dec_us")):
                d = describe(sub[col])
                d.update({"alg": alg, "payload_bytes": size, "operation": op,
                          "throughput_kib_s": size / d["mean_us"] * 1e6 / 1024,
                          "verification_failures": int((sub.ok == 0).sum())})
                rows.append(d)
    summary = pd.DataFrame(rows)
    front = ["alg", "payload_bytes", "operation"]
    summary = summary[front + [c for c in summary.columns if c not in front]]

    comp = []
    pairs = [(a, b) for i, a in enumerate(algs) for b in algs[i + 1:]]
    for size in sizes:
        for op, col in (("encrypt", "enc_us"), ("decrypt", "dec_us")):
            for a, b in pairs:
                xa = data[(data.alg == a) & (data.payload_bytes == size)][col]
                xb = data[(data.alg == b) & (data.payload_bytes == size)][col]
                if len(xa) < 2 or len(xb) < 2:
                    continue
                t, df, p = welch(xa, xb)
                u_p = stats.mannwhitneyu(xa, xb, alternative="two-sided").pvalue
                comp.append({
                    "payload_bytes": size, "operation": op, "alg_a": a, "alg_b": b,
                    "mean_a_us": xa.mean(), "mean_b_us": xb.mean(),
                    "diff_a_minus_b_us": xa.mean() - xb.mean(),
                    "ratio_b_over_a": xb.mean() / xa.mean(),
                    "welch_t": t, "welch_df": df, "p_welch": p,
                    "p_mannwhitney": u_p, "hedges_g": hedges_g(xa, xb),
                })
    comparisons = pd.DataFrame(comp)
    if not comparisons.empty:
        comparisons["p_welch_holm"] = holm(comparisons.p_welch)
        comparisons["significant_holm_0.05"] = comparisons.p_welch_holm < ALPHA

    reg = []
    for alg in algs:
        sub = data[data.alg == alg]
        for op, col in (("encrypt", "enc_us"), ("decrypt", "dec_us")):
            r = stats.linregress(sub.payload_bytes, sub[col])
            reg.append({"alg": alg, "operation": op, "slope_us_per_byte": r.slope,
                        "intercept_us": r.intercept, "r_squared": r.rvalue ** 2,
                        "slope_stderr": r.stderr, "n": len(sub)})
    regression = pd.DataFrame(reg)

    key_rows = []
    for alg in algs:
        sub = keys[keys.alg == alg]
        if not sub.empty:
            d = describe(sub.keysetup_us)
            d["alg"] = alg
            key_rows.append(d)
    keysummary = pd.DataFrame(key_rows)
    if not keysummary.empty:
        keysummary = keysummary[["alg"] + [c for c in keysummary.columns if c != "alg"]]
    return algs, sizes, summary, comparisons, regression, keysummary


# ----------------------------------------------------------------- charts
def style_axes(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def line_chart(summary, algs, sizes, op, ylabel, title, path, value="mean_us"):
    fig, ax = plt.subplots(figsize=(7.5, 4.6), dpi=200)
    style_axes(ax)
    ends = []
    for alg in algs:
        s = summary[(summary.alg == alg) & (summary.operation == op)].sort_values("payload_bytes")
        y = s[value]
        if value == "mean_us":
            err = [y - s.ci95_low_us, s.ci95_high_us - y]
            ax.errorbar(s.payload_bytes, y, yerr=err, color=ALG_COLOR.get(alg), linewidth=2,
                        marker=ALG_MARKER.get(alg, "o"), markersize=6, capsize=3,
                        label=ALG_LABEL.get(alg, alg))
        else:
            ax.plot(s.payload_bytes, y, color=ALG_COLOR.get(alg), linewidth=2,
                    marker=ALG_MARKER.get(alg, "o"), markersize=6, label=ALG_LABEL.get(alg, alg))
        last = s.iloc[-1]
        ends.append([last[value], last.payload_bytes])
    # End-of-line value labels, nudged apart so they never overlap
    lo, hi = ax.get_ylim()
    gap = 0.045 * (hi - lo)
    ends.sort()
    placed = []
    for yv, xv in ends:
        ypos = yv if not placed else max(yv, placed[-1] + gap)
        placed.append(ypos)
        ax.annotate(f"{yv:.1f}", (xv, yv), xytext=(xv * 1.08, ypos), textcoords="data",
                    va="center", fontsize=8, color=INK2)
    ax.set_xscale("log", base=2)
    ax.set_xticks(sizes)
    ax.set_xticklabels([str(s) for s in sizes])
    ax.set_xlabel("Payload size (bytes, log scale)", color=INK2, fontsize=10)
    ax.set_ylabel(ylabel, color=INK2, fontsize=10)
    ax.set_title(title, color=INK, fontsize=12, loc="left")
    ax.legend(frameon=False, fontsize=9, labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def boxplot(data, algs, size, path):
    sub = data[data.payload_bytes == size]
    fig, axes = plt.subplots(1, 2, figsize=(8, 4), dpi=200)
    for ax, (op, col) in zip(axes, (("Encryption", "enc_us"), ("Decryption", "dec_us"))):
        style_axes(ax)
        vals = [sub[sub.alg == a][col].values for a in algs]
        bp = ax.boxplot(vals, patch_artist=True, showfliers=True, widths=0.55,
                        flierprops={"markersize": 2, "markeredgecolor": INK2, "alpha": 0.5},
                        medianprops={"color": INK, "linewidth": 1.5})
        for patch, a in zip(bp["boxes"], algs):
            patch.set_facecolor(ALG_COLOR.get(a))
            patch.set_alpha(0.85)
            patch.set_edgecolor("white")
        ax.set_xticks(range(1, len(algs) + 1))
        ax.set_xticklabels([ALG_LABEL.get(a, a).replace(" (", "\n(") for a in algs], fontsize=8)
        ax.set_title(f"{op}, {size} B", color=INK, fontsize=11, loc="left")
        ax.set_ylabel("Time per message (µs)", color=INK2, fontsize=9)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ----------------------------------------------------------------- report
def fmt_p(p):
    return "p < 0.001" if p < 0.001 else f"p = {p:.3f}"


def write_report(path, env, algs, sizes, summary, comparisons, regression, keysummary, memory, data):
    L = []
    L.append("# Benchmark results (auto-generated draft)\n")
    L.append("Check every sentence against the tables before copying it into the thesis.\n")
    if not env.empty:
        e = env.drop_duplicates("key").set_index("key")["value"]
        L.append("## Test environment\n")
        for k in ("chip", "chip_revision", "cpu_mhz", "sdk", "arduino_core", "iterations", "warmup"):
            if k in e:
                L.append(f"- {k}: {e[k]}")
        L.append("")
    fails = int((data.ok == 0).sum())
    L.append(f"Verification failures across all {len(data)} measured messages: **{fails}**.\n")

    L.append("## Mean time per message (µs, mean ± SD)\n")
    for op in ("encrypt", "decrypt"):
        L.append(f"### {op.capitalize()}\n")
        L.append("| Payload (B) | " + " | ".join(ALG_LABEL.get(a, a) for a in algs) + " |")
        L.append("|---|" + "---|" * len(algs))
        for size in sizes:
            cells = []
            for a in algs:
                r = summary[(summary.alg == a) & (summary.payload_bytes == size) & (summary.operation == op)]
                cells.append(f"{r.mean_us.iloc[0]:.2f} ± {r.sd_us.iloc[0]:.2f}" if not r.empty else "-")
            L.append(f"| {size} | " + " | ".join(cells) + " |")
        L.append("")

    if not comparisons.empty and "ASCON128" in algs:
        L.append("## ASCON-128 compared with each AES-128-GCM variant\n")
        for op in ("encrypt", "decrypt"):
            for other in [a for a in algs if a != "ASCON128"]:
                c = comparisons[(comparisons.operation == op) & (comparisons.alg_a == "ASCON128") &
                                (comparisons.alg_b == other)].sort_values("payload_bytes")
                parts = []
                for _, r in c.iterrows():
                    faster = "faster" if r.ratio_b_over_a > 1 else "slower"
                    factor = r.ratio_b_over_a if r.ratio_b_over_a > 1 else 1 / r.ratio_b_over_a
                    sig = "significant" if r["significant_holm_0.05"] else "not significant"
                    parts.append(f"{int(r.payload_bytes)} B: {factor:.2f}x {faster} "
                                 f"({fmt_p(r.p_welch_holm)}, Holm; g = {r.hedges_g:.2f}; {sig})")
                L.append(f"- **{op.capitalize()} vs {ALG_LABEL.get(other, other)}** - ASCON-128 was " + "; ".join(parts) + ".")
        L.append("")

    L.append("## Scalability (linear regression: time = b0 + b1 x payload)\n")
    L.append("| Algorithm | Operation | b1 (µs/byte) | b0 (µs) | R² |")
    L.append("|---|---|---|---|---|")
    for _, r in regression.iterrows():
        L.append(f"| {ALG_LABEL.get(r.alg, r.alg)} | {r.operation} | {r.slope_us_per_byte:.4f} | {r.intercept_us:.2f} | {r.r_squared:.4f} |")
    L.append("")

    if not keysummary.empty:
        L.append("## Key setup (clear + setKey)\n")
        L.append("| Algorithm | Mean (µs) | SD (µs) |")
        L.append("|---|---|---|")
        for _, r in keysummary.iterrows():
            L.append(f"| {ALG_LABEL.get(r.alg, r.alg)} | {r.mean_us:.3f} | {r.sd_us:.3f} |")
        L.append("")

    if not memory.empty:
        L.append("## RAM\n")
        L.append("| Algorithm | Context object (B) | Extra stack, 1024-B encrypt+decrypt (B): max over runs | min over runs |")
        L.append("|---|---|---|---|")
        for alg in [a for a in ALG_ORDER if a in memory.alg.unique()]:
            m = memory[memory.alg == alg]
            L.append(f"| {ALG_LABEL.get(alg, alg)} | {m.context_bytes.max()} | {m.stack_crypto_bytes.max()} | {m.stack_crypto_bytes.min()} |")
        L.append("")
    L.append("Figures: fig_encryption_time.png, fig_decryption_time.png, fig_throughput.png, fig_boxplot_*.png\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Analyse crypto_benchmark.ino logs")
    ap.add_argument("logs", nargs="+", help="one or more captured log files")
    ap.add_argument("--out", default="results", help="output folder")
    ap.add_argument("--box-size", type=int, default=256, help="payload size for the box plot")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    data, keys, mem, env, quality = parse_logs(args.logs)
    algs, sizes, summary, comparisons, regression, keysummary = build_tables(data, keys)

    out = lambda name: os.path.join(args.out, name)
    summary.to_csv(out("timing_summary.csv"), index=False)
    comparisons.to_csv(out("comparisons.csv"), index=False)
    regression.to_csv(out("regression.csv"), index=False)
    keysummary.to_csv(out("keysetup_summary.csv"), index=False)
    mem.to_csv(out("memory.csv"), index=False)
    env.to_csv(out("environment.csv"), index=False)
    quality.to_csv(out("data_quality.csv"), index=False)
    # Repeatability: mean per run, and coefficient of variation of the run means
    per_run = (data.melt(id_vars=["run", "alg", "payload_bytes"], value_vars=["enc_us", "dec_us"],
                         var_name="operation", value_name="us")
               .groupby(["alg", "payload_bytes", "operation", "run"])["us"].mean().unstack("run"))
    per_run["cv_between_runs_percent"] = 100 * per_run.std(axis=1, ddof=1) / per_run.mean(axis=1)
    per_run.reset_index().to_csv(out("run_consistency.csv"), index=False)
    print(quality.to_string(index=False))
    try:
        with pd.ExcelWriter(out("results.xlsx")) as xw:
            for name, df in (("timing_summary", summary), ("comparisons", comparisons),
                             ("regression", regression), ("keysetup", keysummary),
                             ("memory", mem), ("environment", env), ("data_quality", quality)):
                df.to_excel(xw, sheet_name=name, index=False)
    except ImportError:
        print("openpyxl not installed - skipped results.xlsx (pip install openpyxl)")

    line_chart(summary, algs, sizes, "encrypt", "Mean time per message (µs, 95% CI)",
               "Encryption time vs payload size", out("fig_encryption_time.png"))
    line_chart(summary, algs, sizes, "decrypt", "Mean time per message (µs, 95% CI)",
               "Decryption time vs payload size", out("fig_decryption_time.png"))
    line_chart(summary, algs, sizes, "encrypt", "Encryption throughput (KiB/s)",
               "Encryption throughput vs payload size", out("fig_throughput.png"), value="throughput_kib_s")
    box = args.box_size if args.box_size in sizes else sizes[len(sizes) // 2]
    boxplot(data, algs, box, out(f"fig_boxplot_{box}B.png"))
    write_report(out("report.md"), env, algs, sizes, summary, comparisons, regression, keysummary, mem, data)

    print(f"Parsed {len(data)} messages, {data.alg.nunique()} algorithms, {len(sizes)} payload sizes.")
    print(f"Verification failures: {int((data.ok == 0).sum())}")
    print(f"Results written to: {os.path.abspath(args.out)}")


if __name__ == "__main__":
    main()
