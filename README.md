# Full MQTT run — step by step

*The complete 13,500-message end-to-end experiment: three repetitions, five configurations, three payload profiles, plus the broker observer, 100 injected attacks and the analysis. About thirty minutes from first command to final report.*

*Commands are written for macOS or Linux, because that is the laptop this is being run from. Section 9 gives the three Windows differences. This document is the MQTT stage of `Demo_Runbook_Full.md` expanded; that document also covers the security tests, the benchmark and the footprint.*

---

## 1. What this run produces

| | |
|---|---|
| Messages | 13,500 — 3 repetitions × 5 configurations × 3 profiles × 300 |
| Blocks | 45, each of 300 messages at 10 per second |
| Duration | **24 minutes** of transmission, about 8 minutes per repetition |
| Then | 100 injected attacks (~30 s) and the analysis (~1 min) |
| Output | Delivery, cryptographic time, round-trip time, message overhead, broker load, eavesdropping and attack tables — the same tables as Section 4.12 of the thesis |

The one table this produces that a short demo cannot is **round-trip time per repetition**. That is what shows the latency tails belong to the network rather than the algorithms, and it needs all three repetitions to exist.

---

## 2. Before you start

Work down the list. Each item has an expected result; if it does not appear, fix it before going on.

**2.1 Both sketch folders carry the thesis configuration.** Check `mqtt_config.h` in `mqtt_publisher/` and `mqtt_subscriber/`:

```
grep -E "MESSAGES_PER_BLOCK|REPETITIONS|SEND_INTERVAL_MS|START_DELAY_S" \
     mqtt_experiment/mqtt_publisher/mqtt_config.h \
     mqtt_experiment/mqtt_subscriber/mqtt_config.h
```

*Expect:* `300`, `3`, `100`, `15` — **the same in both files**.

**2.2 The shared files are identical in both folders.** The subscriber compares every recovered payload against its own copy of the record, so a difference here fails every message:

```
for f in telemetry_data.h secure_msg.h mqtt_config.h; do
  if diff -q mqtt_experiment/mqtt_publisher/$f mqtt_experiment/mqtt_subscriber/$f >/dev/null; then
    echo "OK   $f"
  else
    echo "DIFF $f  <-- fix before flashing"
  fi
done
```

*Expect:* three `OK` lines.

**2.3 Flash both boards.** Subscriber first, then publisher. Board *ESP32 Dev Module*.

**2.4 Identify the two ports.**

```
ls /dev/cu.*
```

Write them down — you will type them four times:

- publisher `/dev/cu.usbserial-__________`
- subscriber `/dev/cu.usbserial-__________`

Use the `cu.` name, never `tty.`; the `tty.` device blocks waiting for a carrier signal that never comes, and the capture hangs with no error.

**2.5 Close the Arduino Serial Monitor.** A port opens in one program at a time. This is the most common way the run fails at the first command.

**2.6 The Pi is up and the broker is running.**

```
ping -c 3 192.168.100.16
ssh pi@192.168.100.16 'systemctl is-active mosquitto'
```

*Expect:* replies, then `active`.

**2.7 A scratch folder, so nothing overwrites the thesis logs.**

Run steps 2.1 and 2.2 from the repository root, then move into a scratch folder **inside
`mqtt_experiment/`**, because every command from Step 3 onwards uses `../tools/` and `../analysis/`:

```
cd mqtt_experiment
mkdir -p demo_full && cd demo_full
```

---

## 3. Terminal map

Five terminals. Open them all now.

| # | Where | Runs |
|---|---|---|
| A | Pi (ssh) | broker monitor |
| B | Pi (ssh) | observer, later the attack injector |
| C | Laptop | subscriber capture |
| D | Laptop | publisher capture |
| E | Laptop | second subscriber capture, then the analysis |

---

## 4. The run

### Step 1 — Broker monitor *(terminal A, 10 s)*

```
cd ~/mqtt_experiment/pi
python3 broker_monitor.py --out ~/demo_usage.csv --iface wlan0
```

*Expect:* a header line, then a sample per second. Leave it running for the whole experiment.

---

### Step 2 — Observer *(terminal B, 10 s)*

```
cd ~/mqtt_experiment/pi
python3 broker_observer.py observe --out ~/demo_observer.csv
```

*Expect:* `Running: mosquitto_sub …` and then nothing until traffic starts. It prints a progress line every 500 messages.

---

### Step 3 — Subscriber *(terminal C, 10 s)*

**The subscriber must be listening before the publisher's countdown ends.**

```
python3 ../tools/capture_serial.py /dev/cu.usbserial-XXXX demo_sub.txt --timeout-min 45
```

Press the subscriber board's **reset** button.

*Expect:*
```
# BEGIN mqtt_subscriber v1.0
# Wi-Fi OK, ip=… rssi=… dBm
# connecting MQTT 192.168.100.16:1883 ... OK
# waiting for publisher...
```

> `--timeout-min 45` matters. The capture script gives up after thirty minutes by default, and a 24-minute run started a few minutes early would be cut off before the end.

---

### Step 4 — Publisher *(terminal D, 15 s)*

```
python3 ../tools/capture_serial.py /dev/cu.usbserial-YYYY demo_pub.txt --timeout-min 45
```

Press the publisher board's **reset** button.

*Expect:* the `ENV` block, then the headers, then the countdown:
```
ENV,role,publisher
ENV,messages_per_block,300
ENV,repetitions,3
ENV,first_counter,…
PUBHDR,run,rep,alg,profile,counter,record,plaintext_bytes,wire_bytes,enc_us,publish_ok,rssi
RTTHDR,run,counter,rtt_us
# starting in 15 s
```

Check `ENV,messages_per_block` reads **300** and `ENV,repetitions` reads **3**. If they say 30 and 1 you are about to run the short demo instead — stop, fix `mqtt_config.h`, reflash.

---

### Step 5 — The 24 minutes

Terminal D scrolls `PUB` and `RTT` lines; terminal C scrolls `SUB` lines ending `OK,1`. Each block ends with a `SUMMARY` line in terminal C:

```
SUMMARY,run=… rep=1 alg=NONE profile=compact,received=300,ok=300,auth_fail=0,replay=0,malformed=0,mismatch=0
```

**Progress checkpoints.** Each repetition is 15 blocks and takes about 8 minutes.

| Elapsed | Should be in | Check |
|---|---|---|
| 0:15 | block 1 | first `SUB` lines appear in terminal C |
| 8 min | end of repetition 1 | 15 `SUMMARY` lines so far |
| 16 min | end of repetition 2 | 30 `SUMMARY` lines |
| 24 min | end of repetition 3 | 45 `SUMMARY` lines, then `RUN_END` and `# END` |

Count them at any point without disturbing anything:

```
grep -c "^SUMMARY," demo_sub.txt
```

**If terminal D has stopped scrolling for more than about thirty seconds, something has stalled.** Find out at minute 8, not at minute 24. Go to Section 8.

The algorithm order rotates in each repetition, which is deliberate: it stops any one configuration always running in the same conditions.

---

### Step 6 — Stop the observer *(terminal B, 30 s)*

When terminal D prints `# CTRL RUN_END` and then `# END`, press `Ctrl-C` in terminal B.

*Expect:*
```
Done: 13500 data messages, plaintext readable in 2700
```

2,700 is exactly the three unencrypted blocks per repetition × 3 repetitions × 300. Every protected message was unreadable.

Show why, on the Pi:

```
python3 - <<'EOF'
import csv
rows = [r for r in csv.DictReader(open('/home/pi/demo_observer.csv')) if r['alg']]
for alg in ('NONE', 'ASCON_AEAD128', 'AESGCM_HW'):
    r = next(x for x in rows if x['alg'] == alg)
    print(f"\n--- {alg} ---")
    print(bytes.fromhex(r['hex'])[16:96])
EOF
```

*Expect:* readable JSON for `NONE`, unreadable bytes for the other two.

---

### Step 7 — The attacks *(terminals E and B, 1 min)*

The subscriber is still running. Start a **second** capture of it, in terminal E:

```
python3 ../tools/capture_serial.py /dev/cu.usbserial-XXXX demo_sub_attack.txt --no-begin
```

> `--no-begin` is required. The board is already past its `# BEGIN` line, and without this flag the capture waits for a line that will never come and records nothing.

Then, in terminal B on the Pi:

```
python3 broker_observer.py attack --captured ~/demo_observer.csv --out ~/demo_attack.csv --per-alg 5
```

100 injections in about 30 seconds — for each of the four algorithms, five exact replays, five flipped ciphertext bits, five flipped tag bits, five modified headers and five truncated bodies.

*Expect, in terminal E:*
```
SUB,…,REPLAY,0
SUB,…,AUTH_FAIL,0
```
with a plaintext length of `-1` on the `AUTH_FAIL` lines — nothing was decrypted.

Stop the terminal E capture with `Ctrl-C` when the injector finishes.

---

### Step 8 — Analysis *(terminal E, 1 min)*

```
scp pi@192.168.100.16:~/demo_usage.csv    .
scp pi@192.168.100.16:~/demo_observer.csv .
scp pi@192.168.100.16:~/demo_attack.csv   .

python3 ../analysis/analyze_mqtt.py \
  --pub demo_pub.txt --sub demo_sub.txt \
  --broker demo_usage.csv --observer demo_observer.csv \
  --attack-log demo_attack.csv --attack-sub demo_sub_attack.txt \
  --out demo_results
```

Open `demo_results/report_mqtt.md`.

---

## 5. Verifying the run

Before reading the report, confirm the captures are complete. Every number below is fixed by the configuration, so anything else means something was missed.

```
echo "PUB lines     : $(grep -c '^PUB,'     demo_pub.txt)   expect 13500"
echo "RTT lines     : $(grep -c '^RTT,'     demo_pub.txt)   expect 13500"
echo "SUB lines     : $(grep -c '^SUB,'     demo_sub.txt)   expect 13500"
echo "SUMMARY lines : $(grep -c '^SUMMARY,' demo_sub.txt)   expect 45"
echo "OK + match    : $(grep -c ',OK,1$'    demo_sub.txt)   expect 13500"
echo "attacks       : $(( $(wc -l < demo_attack.csv) - 1 ))   expect 100"

awk -F, '$4!=""{n++; if($8==1) v++} END{print "observer      : "n" data messages, "v" readable   expect 13500 and 2700"}' demo_observer.csv
```

A few `RTT` lines short of 13,500 is normal and harmless — those are loopback messages that arrived after their block's collection window closed. `PUB`, `SUB` and `OK + match` short of 13,500 is not normal, and means the run was cut off or messages were lost.

**In the report, look at two tables.**

1. **Delivery** — 900 sent and 900 received in every cell, zero authentication failures, zero JSON mismatches.
2. **Round-trip time per repetition** — read *down* the repetition column, not across the algorithm column. Within one repetition every configuration sits in the same range, including the unencrypted baseline that performs no cryptography at all. Between repetitions the range moves. That is the network, not the algorithm.

---

## 6. What to say, if there is an audience

**Starting the run.** *"Thirteen and a half thousand messages, about twenty-four minutes. Every one is a real telemetry record from a TransJakarta bus on route 6T. The publisher keeps a message counter in flash; that counter becomes the nonce, so no nonce is ever reused even across a reboot, and it never has to be transmitted. It is also how the subscriber detects a replay, which authenticated encryption on its own cannot do."*

**At a `SUMMARY` line.** *"`mismatch=0` means every decrypted payload came back byte-identical to the record the publisher sent."*

**At the observer contrast.** *"Same broker, same observer, same moment. Two thousand seven hundred unencrypted messages readable in full, ten thousand eight hundred protected ones readable not at all — and the broker cannot read them either, because it has no key. That is the gap transport-layer security leaves: TLS protects each hop but terminates at the broker."*

**At the attacks.** *"The exact replay is cryptographically perfect; the tag verifies because it is a real message. It is rejected anyway, by the counter check. The other four change bytes the tag covers. Note the minus one — no plaintext was produced at all."*

**If asked whether 100 attacks prove the cipher is strong.** Say no. A forgery against a 128-bit tag succeeds with probability about 2⁻¹²⁸; a hundred attempts cannot test that. What they test is that the subscriber really calls the tag check, really discards on failure, and really catches a replay the AEAD cannot.

---

## 7. Filling the 24 minutes

The run needs no attention. Do not narrate a scrolling log for twenty minutes.

| Minutes | |
|---|---|
| 0–5 | The six footprint compiles, which need no board and produce Table 4.10 live |
| 5–12 | The message format and nonce derivation on a slide, then the security comparison of Table 2.4 |
| 12–20 | Questions |
| 20–24 | Back to the terminals; point at the `SUMMARY` lines accumulating |

Glance at terminal D every few minutes regardless.

---

## 8. If it goes wrong

| Symptom | Cause and fix |
|---|---|
| `could not open port …: [Errno 16] Resource busy` | Arduino Serial Monitor open, or an earlier capture still running |
| Capture starts and nothing ever appears | `tty.` port used instead of `cu.`, or the reset button was not pressed |
| Publisher runs, subscriber silent | Subscriber started after the countdown ended, or is on a different network. Check its `ip=` line |
| `ENV,messages_per_block,30` | The short-demo configuration is still flashed. Stop, fix `mqtt_config.h` in both folders, reflash both boards |
| Every message `MALFORMED` | The two boards were built from different `secure_msg.h`. Reflash both from the same source |
| `mismatch=1` on every line | `telemetry_data.h` differs between the two folders |
| Every message `REPLAY` | The subscriber holds a counter above the publisher's. Reset the subscriber; its accepted-counter lives in RAM and starts at zero |
| Capture stops at exactly 30 minutes | `--timeout-min 45` was omitted |
| Attack injection produces no `AUTH_FAIL` lines | The second subscriber capture was started without `--no-begin` |
| The run dies partway | **Do not restart it.** There is no time to run 24 minutes twice. Say so, switch to the rehearsal output, and continue from Step 6. The observer one-liner works offline against a saved capture |

---

## 9. If you are on Windows instead

Three differences, and nothing else changes:

| | macOS or Linux | Windows |
|---|---|---|
| Port name | `/dev/cu.usbserial-0001` | `COM5` |
| Path separator | `../tools/capture_serial.py` | `..\tools\capture_serial.py` |
| Long-command continuation | `\` at end of line | `^` at end of line |

Appendix H.8 has the full translation, including the `grep`, `awk` and `diff` checks above, which need Git Bash or WSL on Windows.

---

## 10. Afterwards

1. **Keep the output in `demo_full/`.** Do not let it overwrite `results_run3/`, which is what Chapter IV reports.
2. **Note the counter** the publisher reached. A full run consumes 13,500 values and reserves them in blocks of 10,000; it should never go backwards.
3. **Leave the thesis configuration flashed** — `MESSAGES_PER_BLOCK 300`, `REPETITIONS 3` — so the boards, the repository and the thesis agree.
