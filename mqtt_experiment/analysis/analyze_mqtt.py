"""
analyze_mqtt.py - analysis of the end-to-end MQTT experiment
(ESP32 publisher -> Raspberry Pi Mosquitto broker -> ESP32 subscriber)

Usage:
    python analyze_mqtt.py --pub publisher_run1.txt --sub subscriber_run1.txt \
        [--broker broker_usage.csv] [--observer broker_observer.csv] \
        [--attack-log attack_log.csv --attack-sub subscriber_attack.txt] --out results_mqtt

Outputs: mqtt_summary.csv, rtt_tests.csv, broker_blocks.csv, eavesdrop.csv, attack_results.csv,
         fig_rtt_boxplot.png, fig_crypto_time.png, fig_wire_overhead.png, report_mqtt.md
"""
import argparse
import math
import os
import re

import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ALGS = ["NONE", "ASCON128", "ASCON_AEAD128", "AESGCM_SW", "AESGCM_HW"]
LABEL = {"NONE": "No encryption", "ASCON128": "ASCON-128 (v1.2)", "ASCON_AEAD128": "Ascon-AEAD128 (SP 800-232)", "AESGCM_SW": "AES-128-GCM (SW)", "AESGCM_HW": "AES-128-GCM (HW)"}
COLOR = {"NONE": "#8a8984", "ASCON128": "#2a78d6", "ASCON_AEAD128": "#7b4fc9", "AESGCM_SW": "#eb6834", "AESGCM_HW": "#1baf7a"}
PROFILES = ["compact", "standard", "extended"]
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"

RE_PUB = re.compile(r"^PUB,(\d+),(\d+),(NONE|ASCON_AEAD128|ASCON128|AESGCM_SW|AESGCM_HW),(compact|standard|extended),(\d+),(\d+),(\d+),(\d+),(\d+\.\d{4}),([01]),(-?\d+)$")
RE_RTT = re.compile(r"^RTT,(\d+),(\d+),(\d+)$")
RE_SUB = re.compile(r"^SUB,(\d+),(NONE|ASCON_AEAD128|ASCON128|AESGCM_SW|AESGCM_HW),(compact|standard|extended),(\d+),(\d+),(\d+),(-?\d+),(\d+\.\d{4}),(OK|AUTH_FAIL|REPLAY|MALFORMED),([01])$")
RE_SUB_MAL = re.compile(r"^SUB,(\d+),-,-,-,-,(\d+),-1,0,MALFORMED,0$")


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            yield raw.strip().replace("\x00", "")


RE_BLOCK = re.compile(r"^BLOCK,(\d+),(\d+),(NONE|ASCON_AEAD128|ASCON128|AESGCM_SW|AESGCM_HW),(compact|standard|extended),(\d+),(\d+)$")


def parse_pub_meta(path):
    env, blocks = {}, []
    for line in read_lines(path):
        if line.startswith("ENV,"):
            p = line.split(",", 2)
            if len(p) == 3:
                env[p[1]] = p[2]
        m = RE_BLOCK.match(line)
        if m:
            blocks.append((int(m.group(2)), m.group(3), m.group(4), int(m.group(5)), int(m.group(6))))
    return env, pd.DataFrame(blocks, columns=["rep", "alg", "profile", "sent", "publish_failed"])


def parse_pub(path):
    pub, rtt = [], []
    for line in read_lines(path):
        m = RE_PUB.match(line)
        if m:
            g = m.groups()
            pub.append((int(g[0]), int(g[1]), g[2], g[3], int(g[4]), int(g[5]), int(g[6]), int(g[7]), float(g[8]), int(g[9]), int(g[10])))
            continue
        m = RE_RTT.match(line)
        if m:
            rtt.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    pub = pd.DataFrame(pub, columns=["run", "rep", "alg", "profile", "counter", "record", "pt_bytes", "wire_bytes", "enc_us", "publish_ok", "rssi"])
    rtt = pd.DataFrame(rtt, columns=["run", "counter", "rtt_us"]).drop_duplicates("counter")
    return pub.drop_duplicates("counter"), rtt


def parse_sub(path):
    rows = []
    for line in read_lines(path):
        m = RE_SUB.match(line)
        if m:
            g = m.groups()
            rows.append((int(g[0]), g[1], g[2], int(g[3]), int(g[4]), int(g[5]), int(g[6]), float(g[7]), g[8], int(g[9])))
        elif RE_SUB_MAL.match(line):
            mm = RE_SUB_MAL.match(line)
            rows.append((int(mm.group(1)), "?", "?", -1, -1, int(mm.group(2)), -1, 0.0, "MALFORMED", 0))
    return pd.DataFrame(rows, columns=["rx_ms", "alg", "profile", "counter", "record", "wire_bytes", "pt_bytes", "dec_us", "status", "json_match"])


def desc(x, prefix):
    x = np.asarray(x, float)
    if len(x) == 0:
        return {f"{prefix}_{k}": np.nan for k in ("n", "mean", "sd", "median", "p95", "p99")}
    return {f"{prefix}_n": len(x), f"{prefix}_mean": x.mean(), f"{prefix}_sd": x.std(ddof=1) if len(x) > 1 else np.nan,
            f"{prefix}_median": np.median(x), f"{prefix}_p95": np.percentile(x, 95), f"{prefix}_p99": np.percentile(x, 99)}


def summarise(pub, rtt, sub, blocks, env):
    lo = int(env.get("first_counter", 0))
    hi = int(env.get("last_counter", 2**63))
    sub = sub[(sub.counter >= lo) & (sub.counter <= hi)]
    sub_ok = sub[sub.status == "OK"]
    pub = pub.merge(rtt[["counter", "rtt_us"]], on="counter", how="left")
    rows = []
    for alg in ALGS:
        for prof in PROFILES:
            p = pub[(pub.alg == alg) & (pub.profile == prof)]
            b = blocks[(blocks.alg == alg) & (blocks.profile == prof)]
            if p.empty and b.empty:
                continue
            s = sub[(sub.alg == alg) & (sub.profile == prof)]
            ok = sub_ok[(sub_ok.alg == alg) & (sub_ok.profile == prof)]
            if "messages_per_block" in env and "repetitions" in env:
                sent = int(env["messages_per_block"]) * int(env["repetitions"])   # BLOCK lines can be lost on serial
            else:
                sent = int(b.sent.sum()) if not b.empty else len(p)
            failed = int(b.publish_failed.sum()) if not b.empty else int((p.publish_ok == 0).sum())
            received = int(ok.counter.nunique())
            r = {"alg": alg, "profile": prof, "sent": sent, "publish_failed": failed, "received_ok": received,
                 "lost": max(0, sent - failed - int(s.counter.nunique())),
                 "duplicates": int(s.counter.duplicated().sum()),
                 "late_or_reordered": int((s.status == "REPLAY").sum()),
                 "auth_fail": int((s.status == "AUTH_FAIL").sum()),
                 "json_mismatch": int((ok.json_match == 0).sum()),
                 "pt_bytes_mean": ok.pt_bytes.mean(), "wire_bytes_mean": ok.wire_bytes.mean(),
                 "overhead_bytes": (ok.wire_bytes - ok.pt_bytes).mean(),
                 "rssi_mean_dbm": p.rssi.mean(), "publisher_log_lines": len(p)}
            r["loss_percent"] = 100 * r["lost"] / (sent - failed) if sent - failed else np.nan
            r["overhead_percent"] = 100 * r["overhead_bytes"] / r["pt_bytes_mean"]
            r.update(desc(p.enc_us, "enc_us"))
            r.update(desc(ok.dec_us, "dec_us"))
            r.update(desc(p.rtt_us.dropna() / 1000, "rtt_ms"))
            r["rtt_missing"] = int(p.rtt_us.isna().sum())
            crypto_ms = (r["enc_us_median"] + r["dec_us_median"]) / 1000
            r["e2e_estimate_ms"] = crypto_ms + r["rtt_ms_median"] / 2
            r["crypto_share_of_latency_percent"] = 100 * crypto_ms / r["e2e_estimate_ms"] if r["e2e_estimate_ms"] > 0 else np.nan
            rows.append(r)
    return pd.DataFrame(rows), pub


def rtt_by_rep(pubj):
    t = pubj.dropna(subset=["rtt_us"]).assign(rtt_ms=lambda d: d.rtt_us / 1000)
    return t.groupby(["rep", "alg"]).rtt_ms.agg(n="count", median="median", p95=lambda x: x.quantile(0.95), max="max").reset_index()


def rtt_tests(pubj):
    rows = []
    for prof in PROFILES:
        base = pubj[(pubj.profile == prof)]
        for a, b in [("NONE", "ASCON128"), ("NONE", "ASCON_AEAD128"), ("NONE", "AESGCM_SW"), ("NONE", "AESGCM_HW"),
                     ("ASCON128", "ASCON_AEAD128"),
                     ("ASCON128", "AESGCM_SW"), ("ASCON128", "AESGCM_HW")]:
            xa = base[base.alg == a].rtt_us.dropna() / 1000
            xb = base[base.alg == b].rtt_us.dropna() / 1000
            if len(xa) < 3 or len(xb) < 3:
                continue
            t = stats.ttest_ind(xa, xb, equal_var=False)
            u = stats.mannwhitneyu(xa, xb, alternative="two-sided")
            gt = (xa.values[:, None] > xb.values[None, :]).mean()
            lt = (xa.values[:, None] < xb.values[None, :]).mean()
            rows.append({"profile": prof, "alg_a": a, "alg_b": b, "median_a_ms": np.median(xa), "median_b_ms": np.median(xb),
                         "median_diff_ms": np.median(xa) - np.median(xb), "cliffs_delta": gt - lt,
                         "mean_diff_ms": xa.mean() - xb.mean(), "p_welch": t.pvalue, "p_mannwhitney": u.pvalue})
    df = pd.DataFrame(rows)
    if not df.empty:
        p = df.p_mannwhitney.values
        order = np.argsort(p)
        adj = np.empty(len(p))
        run = 0
        for rank, idx in enumerate(order):
            run = max(run, (len(p) - rank) * p[idx])
            adj[idx] = min(1, run)
        df["p_mannwhitney_holm"] = adj
        df["significant_0.05"] = df.p_mannwhitney_holm < 0.05
    return df


def broker_blocks(broker_csv, observer_csv, pub, env=None):
    usage = pd.read_csv(broker_csv, comment="#")
    obs = pd.read_csv(observer_csv, dtype={"counter": "string"})
    obs = obs[obs.topic.str.endswith("telemetry") & obs.counter.notna()]
    # captures made before the observer knew algorithm id 4 label those rows "?"
    obs["alg"] = obs["alg"].replace("?", "ASCON_AEAD128")
    obs["counter"] = pd.to_numeric(obs.counter, errors="coerce")
    if env and "first_counter" in env:
        obs = obs[(obs.counter >= int(env["first_counter"])) & (obs.counter <= int(env["last_counter"]))]
    obs = obs.drop_duplicates("counter", keep="first")
    eaves_all = obs.groupby("alg").agg(messages=("counter", "size"), plaintext_visible=("plaintext_visible", "sum")).reset_index()
    obs = obs.merge(pub[["counter", "rep", "alg", "profile"]], on="counter", how="inner", suffixes=("_obs", ""))
    rows = []
    for (rep, alg, prof), g in obs.groupby(["rep", "alg", "profile"]):
        t0, t1 = g.pi_time.min(), g.pi_time.max()
        u = usage[(usage.pi_time >= t0) & (usage.pi_time <= t1)]
        rows.append({"rep": rep, "alg": alg, "profile": prof, "seconds": t1 - t0, "samples": len(u),
                     "mosq_cpu_percent": u.mosq_cpu_percent.mean(), "mosq_rss_kb": u.mosq_rss_kb.mean(),
                     "sys_cpu_percent": u.sys_cpu_percent.mean(), "cpu_temp_c": u.cpu_temp_c.mean()})
    blocks = pd.DataFrame(rows)
    first = obs.pi_time.min()
    idle = usage[usage.pi_time < first - 2]
    idle_row = {"mosq_cpu_percent": idle.mosq_cpu_percent.mean(), "mosq_rss_kb": idle.mosq_rss_kb.mean(),
                "sys_cpu_percent": idle.sys_cpu_percent.mean(), "samples": len(idle)}
    eaves = eaves_all
    eaves["plaintext_visible"] = eaves.plaintext_visible.astype(int)
    eaves["plaintext_visible_percent"] = 100 * eaves.plaintext_visible / eaves.messages
    return blocks, idle_row, eaves


def attack_results(attack_log, attack_sub):
    log = pd.read_csv(attack_log)
    sub = parse_sub(attack_sub)
    n = min(len(log), len(sub))
    log = log.iloc[:n].copy()
    log["observed_status"] = sub.status.values[:n]
    log["as_expected"] = (log.observed_status == log.expected_status) | \
                         ((log["case"] == "truncated") & log.observed_status.isin(["AUTH_FAIL", "MALFORMED"]))
    table = log.groupby(["case", "alg"]).agg(sent=("case", "size"), as_expected=("as_expected", "sum"),
                                             observed=("observed_status", lambda s: "/".join(sorted(set(s))))).reset_index()
    return log, table


def style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def figures(pubj, summary, out):
    algs = [a for a in ALGS if a in pubj.alg.unique()]
    fig, ax = plt.subplots(figsize=(8.5, 4.4), dpi=200)
    style(ax)
    width = 0.8 / len(algs)
    for i, alg in enumerate(algs):
        data = [pubj[(pubj.alg == alg) & (pubj.profile == p)].rtt_us.dropna().values / 1000 for p in PROFILES]
        pos = np.arange(len(PROFILES)) + (i - (len(algs) - 1) / 2) * width
        bp = ax.boxplot(data, positions=pos, widths=width * 0.85, patch_artist=True, showfliers=False,
                        medianprops={"color": INK, "linewidth": 1.4})
        for b in bp["boxes"]:
            b.set_facecolor(COLOR[alg]); b.set_edgecolor("white")
        ax.plot([], [], color=COLOR[alg], linewidth=8, label=LABEL[alg])
    ax.set_xticks(range(len(PROFILES)))
    ax.set_xticklabels(PROFILES)
    ax.set_ylabel("Broker round-trip time (ms)", color=INK2)
    ax.set_title("MQTT round-trip time by payload profile (outliers hidden)", loc="left", color=INK, fontsize=12, pad=28)
    ax.legend(frameon=False, fontsize=8, ncol=4, loc="lower left", bbox_to_anchor=(0, 1.0))
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_rtt_boxplot.png")); plt.close(fig)

    enc_algs = [a for a in algs if a != "NONE"]
    fig, axes = plt.subplots(1, 2, figsize=(9, 4), dpi=200, sharey=True)
    for ax, col, title in zip(axes, ("enc_us_mean", "dec_us_mean"), ("Encryption on publisher", "Decryption on subscriber")):
        style(ax)
        for i, alg in enumerate(enc_algs):
            s = summary[summary.alg == alg].set_index("profile").reindex(PROFILES)
            pos = np.arange(len(PROFILES)) + (i - (len(enc_algs) - 1) / 2) * 0.26
            ax.bar(pos, s[col], width=0.24, color=COLOR[alg], label=LABEL[alg])
            for x, v in zip(pos, s[col]):
                if not np.isnan(v):
                    ax.text(x, v, f"{v:.0f}", ha="center", va="bottom", fontsize=7, color=INK2)
        ax.set_xticks(range(len(PROFILES))); ax.set_xticklabels(PROFILES)
        ax.set_title(title, loc="left", color=INK, fontsize=11)
    axes[0].set_ylabel("Mean time per message (µs)", color=INK2)
    axes[0].legend(frameon=False, fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_crypto_time.png")); plt.close(fig)

    fig, ax = plt.subplots(figsize=(7.5, 4), dpi=200)
    style(ax)
    for i, alg in enumerate(algs):
        s = summary[summary.alg == alg].set_index("profile").reindex(PROFILES)
        pos = np.arange(len(PROFILES)) + (i - (len(algs) - 1) / 2) * 0.2
        ax.bar(pos, s.wire_bytes_mean, width=0.18, color=COLOR[alg], label=LABEL[alg])
    ax.set_xticks(range(len(PROFILES))); ax.set_xticklabels(PROFILES)
    ax.set_ylabel("MQTT payload on the wire (bytes)", color=INK2)
    ax.set_title("Message size: plaintext JSON vs protected message", loc="left", color=INK, fontsize=12)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_wire_overhead.png")); plt.close(fig)


def write_report(path, summary, tests, blocks, idle, eaves, attack_table, by_rep=None):
    L = ["# MQTT end-to-end experiment - results (auto-generated draft)", ""]
    L += ["## Delivery, size and timing per algorithm and payload profile", "",
          "| Algorithm | Profile | Sent | Received OK | Lost % | Auth fail | JSON mismatch | Plaintext (B) | Wire (B) | Overhead (B) | Enc µs (median) | Dec µs (median) | RTT median ms | RTT P95 ms | Crypto share of est. end-to-end |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for _, r in summary.iterrows():
        L.append(f"| {LABEL[r.alg]} | {r.profile} | {r.sent} | {r.received_ok} | {r.loss_percent:.2f} | {r.auth_fail} | {r.json_mismatch} | "
                 f"{r.pt_bytes_mean:.0f} | {r.wire_bytes_mean:.0f} | {r.overhead_bytes:.0f} | {r.enc_us_median:.1f} | "
                 f"{r.dec_us_median:.1f} | {r.rtt_ms_median:.1f} | {r.rtt_ms_p95:.1f} | {r.crypto_share_of_latency_percent:.2f}% |")
    L.append("")
    if tests is not None and not tests.empty:
        L += ["## Round-trip time comparisons (Mann-Whitney U, Holm-corrected)", "",
              "| Profile | A | B | Median A (ms) | Median B (ms) | Median diff (ms) | Cliff's delta | p (Holm) |", "|---|---|---|---|---|---|---|---|"]
        for _, r in tests.iterrows():
            L.append(f"| {r.profile} | {LABEL[r.alg_a]} | {LABEL[r.alg_b]} | {r.median_a_ms:.2f} | {r.median_b_ms:.2f} | "
                     f"{r.median_diff_ms:+.2f} | {r.cliffs_delta:+.2f} | {r.p_mannwhitney_holm:.3g} |")
        L.append("")
    if by_rep is not None and not by_rep.empty:
        L += ["## Round-trip time per repetition (network stability check)", "", "| Repetition | Algorithm | n | Median ms | P95 ms | Max ms |", "|---|---|---|---|---|---|"]
        for _, r in by_rep.iterrows():
            L.append(f"| {r.rep} | {LABEL[r.alg]} | {r.n} | {r['median']:.1f} | {r.p95:.1f} | {r['max']:.1f} |")
        L.append("")
    if blocks is not None and not blocks.empty:
        agg = blocks.groupby("alg")[["mosq_cpu_percent", "mosq_rss_kb", "sys_cpu_percent"]].mean()
        L += ["## Raspberry Pi broker resource usage", "",
              f"Idle (before the run): mosquitto CPU {idle['mosq_cpu_percent']:.2f}%, RSS {idle['mosq_rss_kb']:.0f} kB, system CPU {idle['sys_cpu_percent']:.2f}%.", "",
              "| Algorithm | Mosquitto CPU % (one core) | Mosquitto RSS (kB) | System CPU % |", "|---|---|---|---|"]
        for alg, r in agg.iterrows():
            L.append(f"| {LABEL.get(alg, alg)} | {r.mosq_cpu_percent:.2f} | {r.mosq_rss_kb:.0f} | {r.sys_cpu_percent:.2f} |")
        L.append("")
    if eaves is not None and not eaves.empty:
        L += ["## What an observer on the broker can read", "", "| Algorithm | Messages | Plaintext readable |", "|---|---|---|"]
        for _, r in eaves.iterrows():
            L.append(f"| {LABEL.get(r.alg, r.alg)} | {r.messages} | {r.plaintext_visible} ({r.plaintext_visible_percent:.1f}%) |")
        L.append("")
    if attack_table is not None and not attack_table.empty:
        L += ["## Active attacks injected through the broker", "", "| Attack | Algorithm | Sent | Handled as expected | Subscriber result |", "|---|---|---|---|---|"]
        for _, r in attack_table.iterrows():
            L.append(f"| {r['case']} | {LABEL.get(r.alg, r.alg)} | {r.sent} | {r.as_expected} | {r.observed} |")
        L.append("")
    L.append("Figures: fig_rtt_boxplot.png, fig_crypto_time.png, fig_wire_overhead.png")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pub", nargs="+", required=True)
    ap.add_argument("--sub", nargs="+", required=True)
    ap.add_argument("--broker")
    ap.add_argument("--observer")
    ap.add_argument("--attack-log")
    ap.add_argument("--attack-sub")
    ap.add_argument("--out", default="results_mqtt")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    pubs, rtts = zip(*[parse_pub(p) for p in args.pub])
    pub = pd.concat(pubs, ignore_index=True).drop_duplicates("counter")
    rtt = pd.concat(rtts, ignore_index=True).drop_duplicates("counter")
    sub = pd.concat([parse_sub(s) for s in args.sub], ignore_index=True)
    env, blocks_meta = {}, []
    for p in args.pub:
        e, b = parse_pub_meta(p)
        env.update(e)
        blocks_meta.append(b)
    blocks_meta = pd.concat(blocks_meta, ignore_index=True)
    summary, pubj = summarise(pub, rtt, sub, blocks_meta, env)
    by_rep = rtt_by_rep(pubj)
    by_rep.to_csv(os.path.join(args.out, "rtt_by_repetition.csv"), index=False)
    tests = rtt_tests(pubj)
    summary.to_csv(os.path.join(args.out, "mqtt_summary.csv"), index=False)
    tests.to_csv(os.path.join(args.out, "rtt_tests.csv"), index=False)

    blocks = idle = eaves = attack_table = None
    if args.broker and args.observer:
        blocks, idle, eaves = broker_blocks(args.broker, args.observer, pub, env)
        blocks.to_csv(os.path.join(args.out, "broker_blocks.csv"), index=False)
        eaves.to_csv(os.path.join(args.out, "eavesdrop.csv"), index=False)
    if args.attack_log and args.attack_sub:
        log, attack_table = attack_results(args.attack_log, args.attack_sub)
        log.to_csv(os.path.join(args.out, "attack_results.csv"), index=False)
    figures(pubj, summary, args.out)
    write_report(os.path.join(args.out, "report_mqtt.md"), summary, tests, blocks, idle, eaves, attack_table, by_rep)
    print(f"Publisher messages: {len(pub)}, subscriber lines: {len(sub)}, RTT samples: {len(rtt)}")
    print(f"Results written to {os.path.abspath(args.out)}")


if __name__ == "__main__":
    main()
