#!/usr/bin/env python3
"""
broker_observer.py - what does the broker (or anyone on the broker) actually see?

Needs only the Mosquitto command-line clients:   sudo apt install -y mosquitto-clients

MODE 1 - observe (run during the experiment, on the Raspberry Pi):
    python3 broker_observer.py observe --out broker_observer.csv
  Subscribes to tj/# like an eavesdropper WITHOUT the key and logs, for every message:
  Pi arrival time, size, header fields, and whether telemetry plaintext is readable
  (e.g. the text "vehicle_id" appears in the bytes). Raw messages are stored for mode 2.

MODE 2 - attack (run AFTER the experiment, subscriber still running):
    python3 broker_observer.py attack --captured broker_observer.csv --out attack_log.csv
  Takes captured encrypted messages and publishes manipulated copies to the broker:
    replay      - exact copy of an old, valid message         -> subscriber must report REPLAY
    tamper_ct   - one ciphertext bit flipped                  -> AUTH_FAIL
    tamper_tag  - one tag bit flipped                         -> AUTH_FAIL
    tamper_aad  - header 'profile' byte changed (AAD)         -> AUTH_FAIL
    truncated   - last 10 bytes removed                       -> AUTH_FAIL / MALFORMED
"""
import argparse
import csv
import os
import subprocess
import sys
import tempfile
import time

ALG = {0: "NONE", 1: "ASCON128", 2: "AESGCM_SW", 3: "AESGCM_HW", 4: "ASCON_AEAD128"}
PROFILE = {0: "compact", 1: "standard", 2: "extended"}
PLAINTEXT_MARKERS = [b"vehicle_id", b'"lat"', b'"speed"']


def parse_header(b):
    if len(b) < 16 or b[0] != 0xA5 or b[1] != 1:
        return None
    return {"alg": ALG.get(b[2], "?"), "profile": PROFILE.get(b[3], "?"),
            "record": int.from_bytes(b[4:6], "little"), "counter": int.from_bytes(b[8:16], "little")}


def observe(args):
    cmd = ["mosquitto_sub", "-h", args.host, "-p", str(args.port), "-t", "tj/#",
           "-F", "%U|%t|%l|%x"]
    print("Running:", " ".join(cmd))
    print(f"Writing {args.out} - press Ctrl+C to stop after the publisher finishes")
    n = leaks = 0
    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["pi_time", "topic", "bytes", "alg", "profile", "record", "counter", "plaintext_visible", "hex"])
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
        try:
            for line in proc.stdout:
                parts = line.rstrip("\n").split("|", 3)
                if len(parts) != 4:
                    continue
                ts, topic, length, hx = parts
                raw = bytes.fromhex(hx) if hx else b""
                if topic.endswith("control"):
                    w.writerow([ts, topic, length, "", "", "", "", "", raw.decode(errors="replace")])
                    continue
                h = parse_header(raw) or {"alg": "?", "profile": "?", "record": "", "counter": ""}
                visible = int(any(m in raw for m in PLAINTEXT_MARKERS))
                leaks += visible
                n += 1
                w.writerow([ts, topic, length, h["alg"], h["profile"], h["record"], h["counter"], visible, hx])
                if n % 500 == 0:
                    fh.flush()
                    print(f"  {n} data messages observed, plaintext readable in {leaks}")
        except KeyboardInterrupt:
            pass
        finally:
            proc.terminate()
    print(f"Done: {n} data messages, plaintext readable in {leaks}")


def publish_bytes(args, payload):
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(payload)
        name = tmp.name
    try:
        subprocess.run(["mosquitto_pub", "-h", args.host, "-p", str(args.port), "-t", "tj/telemetry", "-f", name],
                       check=True)
    finally:
        os.unlink(name)


def attack(args):
    rows = []
    with open(args.captured, newline="") as fh:
        for r in csv.DictReader(fh):
            # rows captured before the algorithm id 4 was known are labelled "?"
            if r["alg"] == "?":
                r["alg"] = "ASCON_AEAD128"
            if r["topic"].endswith("telemetry") and r["alg"] in ("ASCON128", "ASCON_AEAD128", "AESGCM_SW", "AESGCM_HW"):
                rows.append(r)
    if not rows:
        sys.exit("No encrypted messages in the capture file.")
    chosen = []
    for alg in ("ASCON128", "ASCON_AEAD128", "AESGCM_SW", "AESGCM_HW"):
        chosen += [r for r in rows if r["alg"] == alg][: args.per_alg]

    cases = {
        "replay": lambda b: b,
        "tamper_ct": lambda b: b[:20] + bytes([b[20] ^ 0x01]) + b[21:],
        "tamper_tag": lambda b: b[:-1] + bytes([b[-1] ^ 0x80]),
        "tamper_aad": lambda b: b[:3] + bytes([(b[3] + 1) % 3]) + b[4:],
        "truncated": lambda b: b[:-10],
    }
    expected = {"replay": "REPLAY", "tamper_ct": "AUTH_FAIL", "tamper_tag": "AUTH_FAIL",
                "tamper_aad": "AUTH_FAIL", "truncated": "AUTH_FAIL"}
    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["pi_time", "case", "alg", "profile", "counter", "bytes", "expected_status"])
        for r in chosen:
            original = bytes.fromhex(r["hex"])
            for case, fn in cases.items():
                payload = fn(original)
                publish_bytes(args, payload)
                w.writerow([f"{time.time():.3f}", case, r["alg"], r["profile"], r["counter"], len(payload), expected[case]])
                print(f"sent {case:10s} {r['alg']:9s} counter={r['counter']}")
                time.sleep(args.gap)
    print(f"Attack messages logged to {args.out}. Now stop the subscriber capture.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["observe", "attack"])
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--out", default=None)
    ap.add_argument("--captured", default="broker_observer.csv")
    ap.add_argument("--per-alg", type=int, default=5)
    ap.add_argument("--gap", type=float, default=0.3)
    args = ap.parse_args()
    if args.mode == "observe":
        args.out = args.out or "broker_observer.csv"
        observe(args)
    else:
        args.out = args.out or "attack_log.csv"
        attack(args)


if __name__ == "__main__":
    main()
