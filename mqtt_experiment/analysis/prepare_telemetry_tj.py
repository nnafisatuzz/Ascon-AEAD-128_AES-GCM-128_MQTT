"""
prepare_telemetry_tj.py - build MQTT telemetry payloads from the REAL TransJakarta
GPS export ("TJ Metadata/gps_history___raw_data_by_bus___*.csv").

Pipeline
  1. Load the export and keep only on-duty fixes (route/trip/assignment present).
  2. Clean: drop duplicate timestamps, sort per assignment, remove GPS jitter
     (fixes that imply an impossible speed), require a sane reporting gap.
  3. Derive the fields the export does not carry: speed (km/h), heading (deg),
     odometer (m within the assignment), moving flag.
  4. Pseudonymise operator identifiers (bus number, assignment number, stop code)
     with a stable mapping written to id_mapping.csv (kept out of the thesis).
  5. Select N assignments and take RECORDS_PER_TRIP consecutive clean records each.
  6. Serialise every record as UTF-8 JSON in three payload profiles and emit
     telemetry_records.csv, telemetry_payloads.csv, telemetry_data.h, dataset_profile.md.

Usage (from the Thesis folder):
    python mqtt_experiment/data_prep/prepare_telemetry_tj.py "TJ Metadata/gps_history___raw_data_by_bus___date_2026-09-23T04_48_01.439294Z.csv" \
        --out mqtt_experiment/data --map "TJ Metadata/id_mapping.csv"
"""
import argparse, hashlib, json, os
from datetime import datetime

import numpy as np
import pandas as pd

R_EARTH = 6371000.0
MAX_SPEED_KMH = 90.0      # above this a 10 s hop is GPS jitter for a city bus
MAX_GAP_S = 60            # a clean run must report at least this often


def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = np.radians(lat1), np.radians(lat2)
    dp, dl = p2 - p1, np.radians(lon2 - lon1)
    a = np.sin(dp / 2) ** 2 + np.cos(p1) * np.cos(p2) * np.sin(dl / 2) ** 2
    return 2 * R_EARTH * np.arcsin(np.sqrt(a))


def bearing(lat1, lon1, lat2, lon2):
    p1, p2 = np.radians(lat1), np.radians(lat2)
    dl = np.radians(lon2 - lon1)
    y = np.sin(dl) * np.cos(p2)
    x = np.cos(p1) * np.sin(p2) - np.sin(p1) * np.cos(p2) * np.cos(dl)
    return (np.degrees(np.arctan2(y, x)) + 360) % 360


def load(path):
    df = pd.read_csv(path, parse_dates=["device_timestamp"])
    df.columns = [c.strip() for c in df.columns]
    return df


def clean(df):
    """Keep on-duty fixes, drop duplicates and GPS jitter; derive motion fields."""
    stats = {"rows_in": len(df)}
    df = df[df["trip_id"].notna() & df["route_id"].notna() & df["no_do"].notna()].copy()
    stats["off_duty_dropped"] = stats["rows_in"] - len(df)

    df = df.sort_values(["no_do", "device_timestamp"])
    before = len(df)
    df = df.drop_duplicates(subset=["no_do", "device_timestamp"], keep="first")
    stats["duplicate_timestamps_dropped"] = before - len(df)

    # iterative jitter removal: recompute speed against the last accepted fix
    keep, jitter = [], 0
    for _, grp in df.groupby("no_do", sort=False):
        idx = grp.index.to_numpy()
        lat = grp["latitude"].to_numpy(); lon = grp["longitude"].to_numpy()
        ts = grp["device_timestamp"].to_numpy()
        last = 0
        keep.append(idx[0])
        for i in range(1, len(idx)):
            dt = (ts[i] - ts[last]) / np.timedelta64(1, "s")
            if dt <= 0:
                jitter += 1
                continue
            d = haversine(lat[last], lon[last], lat[i], lon[i])
            if d / dt * 3.6 > MAX_SPEED_KMH:
                jitter += 1
                continue
            keep.append(idx[i]); last = i
    stats["gps_jitter_dropped"] = jitter
    df = df.loc[keep].copy()

    g = df.groupby("no_do", sort=False)
    df["gap_s"] = g["device_timestamp"].diff().dt.total_seconds()
    prev_lat = g["latitude"].shift(); prev_lon = g["longitude"].shift()
    dist = haversine(prev_lat, prev_lon, df["latitude"], df["longitude"])
    df["step_m"] = dist.fillna(0.0)
    df["speed_kmh"] = np.where(df["gap_s"].to_numpy() > 0,
                               df["step_m"] / df["gap_s"].replace(0, np.nan) * 3.6, 0.0)
    df["speed_kmh"] = df["speed_kmh"].fillna(0.0).round(1)
    df["heading"] = bearing(prev_lat, prev_lon, df["latitude"], df["longitude"]).fillna(0).round(0)
    df.loc[df["step_m"] < 3, "heading"] = np.nan          # heading is meaningless when parked
    df["heading"] = df.groupby("no_do")["heading"].ffill().fillna(0).astype(int)
    df["moving"] = df["speed_kmh"] >= 1.0
    stats["rows_out"] = len(df)
    stats["moving_share"] = float(df["moving"].mean())
    return df, stats


def pick_runs(df, n_trips, per_trip):
    """Pick representative RECORDS_PER_TRIP-record windows from distinct assignments.

    Representative means the share of moving fixes is close to the share over all
    clean on-duty fixes, so the payloads keep the real stop-and-go pattern of a city
    bus instead of showing only free-flowing traffic."""
    target = float(df["moving"].mean())
    runs = []
    for no_do, grp in df.groupby("no_do", sort=False):
        grp = grp.reset_index(drop=True)
        if len(grp) < per_trip:
            continue
        best = None
        for s in range(0, len(grp) - per_trip + 1):
            w = grp.iloc[s:s + per_trip]
            if w["gap_s"].iloc[1:].max() > MAX_GAP_S:
                continue
            score = (-abs(w["moving"].mean() - target), w["current_stop_id"].notna().mean())
            if best is None or score > best[0]:
                best = (score, w)
        if best:
            runs.append({"no_do": no_do, "moving_share": float(best[1]["moving"].mean()), "stop_share": best[0][1],
                         "window": best[1], "cat": best[1]["do_category"].iloc[0],
                         "trip_id": best[1]["trip_id"].iloc[0],
                         "start": best[1]["device_timestamp"].iloc[0]})
    if len(runs) < n_trips:
        raise SystemExit(f"only {len(runs)} assignments have {per_trip} clean consecutive records")
    # closest to the overall moving share first, then spread over different times of day
    runs.sort(key=lambda r: abs(r["moving_share"] - target))
    chosen, hours = [], set()
    for r in runs:
        h = r["start"].hour // 6
        if h in hours:
            continue
        chosen.append(r); hours.add(h)
        if len(chosen) == n_trips:
            break
    for r in runs:
        if len(chosen) == n_trips:
            break
        if r not in chosen:
            chosen.append(r)
    chosen.sort(key=lambda r: r["start"])
    return chosen


def pseudonymise(chosen, map_path):
    mapping = []
    stops = {}
    for t, run in enumerate(chosen, start=1):
        w = run["window"].copy()
        w["trip_no"] = t
        w["veh_pseudo"] = "TJ-001"                     # one physical vehicle in this export
        w["do_pseudo"] = f"DO-{t:02d}"
        w["trip_pseudo"] = f"T{t:02d}"
        codes = []
        for s in w["current_stop_id"]:
            if pd.isna(s):
                codes.append(None)
            else:
                stops.setdefault(s, f"S-{len(stops) + 1:02d}")
                codes.append(stops[s])
        w["stop_pseudo"] = codes
        w["seq"] = range(1, len(w) + 1)
        w["odometer_m"] = w["step_m"].cumsum().round(0).astype(int)
        run["window"] = w
        mapping.append({"kind": "assignment", "real": run["no_do"], "pseudo": f"DO-{t:02d}",
                        "trip_id_real": run["trip_id"], "pseudo_trip": f"T{t:02d}"})
    for real, pseudo in stops.items():
        mapping.append({"kind": "stop", "real": real, "pseudo": pseudo, "trip_id_real": "", "pseudo_trip": ""})
    mapping.append({"kind": "vehicle", "real": chosen[0]["window"]["bus_body_no"].iloc[0],
                    "pseudo": "TJ-001", "trip_id_real": "", "pseudo_trip": ""})
    os.makedirs(os.path.dirname(map_path) or ".", exist_ok=True)
    pd.DataFrame(mapping).to_csv(map_path, index=False)
    return chosen


def payloads(row):
    ts = int(pd.Timestamp(row.device_timestamp).timestamp() * 1000)
    compact = {"vehicle_id": row.veh_pseudo, "ts": ts,
               "lat": round(float(row.latitude), 5), "lon": round(float(row.longitude), 5),
               "speed": float(row.speed_kmh)}
    standard = dict(compact, route=str(row.route_id), trip=row.trip_pseudo,
                    heading=int(row.heading))
    extended = dict(standard, moving=bool(row.moving), do_id=row.do_pseudo, do_type=str(row.do_category),
                    stop=row.stop_pseudo if row.stop_pseudo else "", seq=int(row.seq),
                    odometer_m=int(row.odometer_m), gap_s=int(row.gap_s if row.gap_s == row.gap_s else 0),
                    source=str(row.source))
    dump = lambda d: json.dumps(d, separators=(",", ":"), ensure_ascii=False)
    return dump(compact), dump(standard), dump(extended)


def c_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def write_header(path, rows, src_name, sha):
    n = len(rows)
    with open(path, "w", encoding="utf-8") as f:
        f.write("// telemetry_data.h - generated by prepare_telemetry_tj.py. Do not edit by hand.\n")
        f.write(f"// Source: TransJakarta GPS export {src_name}\n")
        f.write(f"// SHA-256 of source: {sha}\n")
        f.write("// Operator identifiers (bus number, assignment number, stop code) are pseudonymised.\n")
        f.write("#pragma once\n#include <stddef.h>\n")
        f.write(f"#define TELEMETRY_RECORDS {n}\n\n")
        for name, key in (("COMPACT", 0), ("STANDARD", 1), ("EXTENDED", 2)):
            f.write(f"static const char *const TELEMETRY_{name}[TELEMETRY_RECORDS] = {{\n")
            for r in rows:
                f.write(f'    "{c_escape(r[key])}",\n')
            f.write("};\n\n")
        f.write("static const char *const *const TELEMETRY_PROFILES[3] = "
                "{TELEMETRY_COMPACT, TELEMETRY_STANDARD, TELEMETRY_EXTENDED};\n")
        f.write('static const char *const TELEMETRY_PROFILE_NAMES[3] = {"compact", "standard", "extended"};\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--out", default="mqtt_experiment/data")
    ap.add_argument("--map", default="TJ Metadata/id_mapping.csv")
    ap.add_argument("--trips", type=int, default=3)
    ap.add_argument("--per-trip", type=int, default=100)
    a = ap.parse_args()

    sha = hashlib.sha256(open(a.csv, "rb").read()).hexdigest()
    raw = load(a.csv)
    df, stats = clean(raw)
    chosen = pseudonymise(pick_runs(df, a.trips, a.per_trip), a.map)

    recs, rows = [], []
    for run in chosen:
        for row in run["window"].itertuples():
            c, s, e = payloads(row)
            rows.append((c, s, e))
            recs.append({
                "trip_no": row.trip_no, "seq": row.seq, "vehicle_id": row.veh_pseudo,
                "ts_local": row.device_timestamp, "lat": row.latitude, "lon": row.longitude,
                "speed_kmh": row.speed_kmh, "heading": row.heading, "moving": row.moving,
                "route": row.route_id, "trip": row.trip_pseudo, "do_id": row.do_pseudo,
                "do_type": row.do_category, "stop": row.stop_pseudo, "gap_s": row.gap_s,
                "odometer_m": row.odometer_m,
                "compact_bytes": len(rows[-1][0].encode()), "standard_bytes": len(rows[-1][1].encode()),
                "extended_bytes": len(rows[-1][2].encode()),
            })
    out = a.out
    os.makedirs(out, exist_ok=True)
    rec_df = pd.DataFrame(recs)
    rec_df.to_csv(os.path.join(out, "telemetry_records.csv"), index=False)
    pd.DataFrame({"seq": range(1, len(rows) + 1),
                  "compact": [r[0] for r in rows], "compact_bytes": rec_df.compact_bytes,
                  "standard": [r[1] for r in rows], "standard_bytes": rec_df.standard_bytes,
                  "extended": [r[2] for r in rows], "extended_bytes": rec_df.extended_bytes}
                 ).to_csv(os.path.join(out, "telemetry_payloads.csv"), index=False)
    write_header(os.path.join(out, "telemetry_data.h"), rows, os.path.basename(a.csv), sha)

    # ---- profile document
    lines = ["# Telemetry payload dataset (real TransJakarta GPS)", "",
             f"Generated {datetime.now():%d %B %Y} by `prepare_telemetry_tj.py`.", "",
             f"- Source file: `{os.path.basename(a.csv)}`",
             f"- SHA-256: `{sha}`",
             f"- Rows in export: {stats['rows_in']:,}",
             f"- Off-duty rows removed (no route/trip/assignment): {stats['off_duty_dropped']:,}",
             f"- Duplicate timestamps removed: {stats['duplicate_timestamps_dropped']:,}",
             f"- GPS jitter removed (implied speed > {MAX_SPEED_KMH:.0f} km/h): {stats['gps_jitter_dropped']:,}",
             f"- Clean on-duty rows: {stats['rows_out']:,}",
             f"- Share of clean on-duty fixes with the bus moving (>= 1 km/h): {stats['moving_share']*100:.0f}%", "",
             "## Selected assignments", "",
             "| Trip | Pseudonym | Duty type | Start (local) | Records | Moving share | Mean speed (km/h) | Distance (m) |",
             "|---|---|---|---|---|---|---|---|"]
    for run in chosen:
        w = run["window"]
        lines.append(f"| {w.trip_no.iloc[0]} | {w.do_pseudo.iloc[0]} | {run['cat']} | "
                     f"{w.device_timestamp.iloc[0]:%Y-%m-%d %H:%M} | {len(w)} | "
                     f"{w.moving.mean()*100:.0f}% | {w.speed_kmh.mean():.1f} | {int(w.odometer_m.iloc[-1])} |")
    lines += ["", "## Payload profiles", "",
              "| Profile | Fields | Median bytes | Min | Max |", "|---|---|---|---|---|"]
    fields = {"compact": "vehicle_id, ts, lat, lon, speed",
              "standard": "compact + route, trip, heading",
              "extended": "standard + moving, do_id, do_type, stop, seq, odometer_m, gap_s, source"}
    for p in ("compact", "standard", "extended"):
        col = rec_df[f"{p}_bytes"]
        lines.append(f"| {p} | {fields[p]} | {int(col.median())} | {int(col.min())} | {int(col.max())} |")
    lines += ["", "Examples:", ""]
    for p, i in (("compact", 0), ("standard", 1), ("extended", 2)):
        lines.append(f"- **{p}**: `{rows[0][i]}`")
    lines += ["", "## Pseudonymisation", "",
              f"Bus number, assignment numbers and stop codes are replaced by pseudonyms; the mapping is stored "
              f"outside the thesis in `{a.map}`. Route and trip-pattern identifiers of TransJakarta are public "
              "and are kept. Positions and timestamps are unchanged."]
    open(os.path.join(out, "dataset_profile.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")

    print(json.dumps(stats, indent=2))
    print("records", len(rows))
    for p in ("compact", "standard", "extended"):
        c = rec_df[f"{p}_bytes"]
        print(f"{p:9s} median {c.median():6.1f}  min {c.min()}  max {c.max()}")


if __name__ == "__main__":
    main()
