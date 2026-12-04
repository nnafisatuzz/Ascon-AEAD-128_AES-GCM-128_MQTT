# MQTT end-to-end experiment - results (auto-generated draft)

## Delivery, size and timing per algorithm and payload profile

| Algorithm | Profile | Sent | Received OK | Lost % | Auth fail | JSON mismatch | Plaintext (B) | Wire (B) | Overhead (B) | Enc µs (median) | Dec µs (median) | RTT median ms | RTT P95 ms | Crypto share of est. end-to-end |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No encryption | compact | 900 | 900 | 0.00 | 0 | 0 | 85 | 101 | 16 | 0.0 | 0.0 | 11.6 | 41.6 | 0.00% |
| No encryption | standard | 900 | 900 | 0.00 | 0 | 0 | 125 | 141 | 16 | 0.0 | 0.0 | 12.4 | 37.4 | 0.00% |
| No encryption | extended | 900 | 900 | 0.00 | 0 | 0 | 244 | 260 | 16 | 0.0 | 0.0 | 13.9 | 23.1 | 0.00% |
| ASCON-128 (v1.2) | compact | 900 | 900 | 0.00 | 0 | 0 | 85 | 117 | 32 | 144.1 | 136.5 | 11.0 | 16.9 | 4.86% |
| ASCON-128 (v1.2) | standard | 900 | 900 | 0.00 | 0 | 0 | 125 | 157 | 32 | 177.3 | 167.4 | 12.5 | 18.7 | 5.22% |
| ASCON-128 (v1.2) | extended | 900 | 900 | 0.00 | 0 | 0 | 244 | 276 | 32 | 276.4 | 266.6 | 14.8 | 21.8 | 6.82% |
| Ascon-AEAD128 (SP 800-232) | compact | 900 | 900 | 0.00 | 0 | 0 | 85 | 117 | 32 | 103.8 | 106.6 | 12.8 | 47.2 | 3.18% |
| Ascon-AEAD128 (SP 800-232) | standard | 900 | 900 | 0.00 | 0 | 0 | 125 | 157 | 32 | 118.3 | 122.6 | 13.6 | 46.9 | 3.43% |
| Ascon-AEAD128 (SP 800-232) | extended | 900 | 900 | 0.00 | 0 | 0 | 244 | 276 | 32 | 173.6 | 181.6 | 15.2 | 45.9 | 4.46% |
| AES-128-GCM (SW) | compact | 900 | 900 | 0.00 | 0 | 0 | 85 | 117 | 32 | 368.9 | 267.6 | 11.5 | 18.5 | 9.95% |
| AES-128-GCM (SW) | standard | 900 | 900 | 0.00 | 0 | 0 | 125 | 157 | 32 | 423.6 | 324.2 | 12.3 | 35.3 | 10.85% |
| AES-128-GCM (SW) | extended | 900 | 900 | 0.00 | 0 | 0 | 244 | 276 | 32 | 636.4 | 536.1 | 16.4 | 50.7 | 12.48% |
| AES-128-GCM (HW) | compact | 900 | 900 | 0.00 | 0 | 0 | 85 | 117 | 32 | 285.9 | 259.7 | 12.6 | 45.6 | 7.96% |
| AES-128-GCM (HW) | standard | 900 | 900 | 0.00 | 0 | 0 | 125 | 157 | 32 | 343.7 | 317.9 | 13.4 | 44.6 | 9.01% |
| AES-128-GCM (HW) | extended | 900 | 900 | 0.00 | 0 | 0 | 244 | 276 | 32 | 562.2 | 534.8 | 16.7 | 52.6 | 11.62% |

## Round-trip time comparisons (Mann-Whitney U, Holm-corrected)

| Profile | A | B | Median A (ms) | Median B (ms) | Median diff (ms) | Cliff's delta | p (Holm) |
|---|---|---|---|---|---|---|---|
| compact | No encryption | ASCON-128 (v1.2) | 11.56 | 10.99 | +0.58 | +0.05 | 0.284 |
| compact | No encryption | Ascon-AEAD128 (SP 800-232) | 11.56 | 12.80 | -1.24 | -0.27 | 4.8e-22 |
| compact | No encryption | AES-128-GCM (SW) | 11.56 | 11.52 | +0.04 | +0.04 | 0.284 |
| compact | No encryption | AES-128-GCM (HW) | 11.56 | 12.63 | -1.06 | -0.30 | 3e-27 |
| compact | ASCON-128 (v1.2) | Ascon-AEAD128 (SP 800-232) | 10.99 | 12.80 | -1.82 | -0.43 | 1.45e-54 |
| compact | ASCON-128 (v1.2) | AES-128-GCM (SW) | 10.99 | 11.52 | -0.54 | -0.06 | 0.127 |
| compact | ASCON-128 (v1.2) | AES-128-GCM (HW) | 10.99 | 12.63 | -1.64 | -0.36 | 9.97e-39 |
| standard | No encryption | ASCON-128 (v1.2) | 12.38 | 12.51 | -0.13 | -0.09 | 0.00977 |
| standard | No encryption | Ascon-AEAD128 (SP 800-232) | 12.38 | 13.58 | -1.20 | -0.30 | 8.41e-27 |
| standard | No encryption | AES-128-GCM (SW) | 12.38 | 12.29 | +0.09 | -0.03 | 0.289 |
| standard | No encryption | AES-128-GCM (HW) | 12.38 | 13.36 | -0.98 | -0.26 | 4.42e-20 |
| standard | ASCON-128 (v1.2) | Ascon-AEAD128 (SP 800-232) | 12.51 | 13.58 | -1.07 | -0.37 | 1.3e-40 |
| standard | ASCON-128 (v1.2) | AES-128-GCM (SW) | 12.51 | 12.29 | +0.22 | -0.05 | 0.209 |
| standard | ASCON-128 (v1.2) | AES-128-GCM (HW) | 12.51 | 13.36 | -0.86 | -0.29 | 3.18e-26 |
| extended | No encryption | ASCON-128 (v1.2) | 13.93 | 14.84 | -0.91 | -0.28 | 1.78e-24 |
| extended | No encryption | Ascon-AEAD128 (SP 800-232) | 13.93 | 15.23 | -1.30 | -0.37 | 4.52e-41 |
| extended | No encryption | AES-128-GCM (SW) | 13.93 | 16.44 | -2.51 | -0.50 | 9.43e-74 |
| extended | No encryption | AES-128-GCM (HW) | 13.93 | 16.68 | -2.75 | -0.47 | 5.7e-66 |
| extended | ASCON-128 (v1.2) | Ascon-AEAD128 (SP 800-232) | 14.84 | 15.23 | -0.40 | -0.19 | 3.4e-11 |
| extended | ASCON-128 (v1.2) | AES-128-GCM (SW) | 14.84 | 16.44 | -1.60 | -0.35 | 3.12e-37 |
| extended | ASCON-128 (v1.2) | AES-128-GCM (HW) | 14.84 | 16.68 | -1.84 | -0.33 | 1.58e-33 |

## Round-trip time per repetition (network stability check)

| Repetition | Algorithm | n | Median ms | P95 ms | Max ms |
|---|---|---|---|---|---|
| 1 | AES-128-GCM (HW) | 900 | 18.7 | 53.5 | 85.7 |
| 1 | AES-128-GCM (SW) | 900 | 12.5 | 42.4 | 110.7 |
| 1 | ASCON-128 (v1.2) | 900 | 12.5 | 18.6 | 33.8 |
| 1 | Ascon-AEAD128 (SP 800-232) | 900 | 15.8 | 50.9 | 95.6 |
| 1 | No encryption | 900 | 11.8 | 18.9 | 41.7 |
| 2 | AES-128-GCM (HW) | 900 | 16.7 | 51.6 | 94.5 |
| 2 | AES-128-GCM (SW) | 900 | 14.4 | 47.3 | 115.7 |
| 2 | ASCON-128 (v1.2) | 900 | 12.5 | 18.8 | 30.8 |
| 2 | Ascon-AEAD128 (SP 800-232) | 900 | 17.8 | 54.6 | 121.6 |
| 2 | No encryption | 900 | 14.7 | 54.6 | 119.4 |
| 3 | AES-128-GCM (HW) | 900 | 12.6 | 21.4 | 47.6 |
| 3 | AES-128-GCM (SW) | 900 | 12.5 | 20.3 | 34.3 |
| 3 | ASCON-128 (v1.2) | 900 | 12.8 | 20.5 | 44.0 |
| 3 | Ascon-AEAD128 (SP 800-232) | 900 | 11.9 | 18.8 | 29.6 |
| 3 | No encryption | 900 | 12.4 | 21.9 | 43.4 |

## Raspberry Pi broker resource usage

Idle (before the run): mosquitto CPU 0.03%, RSS 8364 kB, system CPU 0.06%.

| Algorithm | Mosquitto CPU % (one core) | Mosquitto RSS (kB) | System CPU % |
|---|---|---|---|
| AES-128-GCM (HW) | 0.04 | 8400 | 0.08 |
| AES-128-GCM (SW) | 0.05 | 8400 | 0.09 |
| ASCON-128 (v1.2) | 0.06 | 8400 | 0.10 |
| Ascon-AEAD128 (SP 800-232) | 0.04 | 8400 | 0.07 |
| No encryption | 0.06 | 8399 | 0.06 |

## What an observer on the broker can read

| Algorithm | Messages | Plaintext readable |
|---|---|---|
| AES-128-GCM (HW) | 2700 | 0 (0.0%) |
| AES-128-GCM (SW) | 2700 | 0 (0.0%) |
| ASCON-128 (v1.2) | 2700 | 0 (0.0%) |
| Ascon-AEAD128 (SP 800-232) | 2700 | 0 (0.0%) |
| No encryption | 2700 | 2700 (100.0%) |

## Active attacks injected through the broker

| Attack | Algorithm | Sent | Handled as expected | Subscriber result |
|---|---|---|---|---|
| replay | AES-128-GCM (HW) | 5 | 5 | REPLAY |
| replay | AES-128-GCM (SW) | 5 | 5 | REPLAY |
| replay | ASCON-128 (v1.2) | 5 | 5 | REPLAY |
| replay | Ascon-AEAD128 (SP 800-232) | 5 | 5 | REPLAY |
| tamper_aad | AES-128-GCM (HW) | 5 | 5 | AUTH_FAIL |
| tamper_aad | AES-128-GCM (SW) | 5 | 5 | AUTH_FAIL |
| tamper_aad | ASCON-128 (v1.2) | 5 | 5 | AUTH_FAIL |
| tamper_aad | Ascon-AEAD128 (SP 800-232) | 5 | 5 | AUTH_FAIL |
| tamper_ct | AES-128-GCM (HW) | 5 | 5 | AUTH_FAIL |
| tamper_ct | AES-128-GCM (SW) | 5 | 5 | AUTH_FAIL |
| tamper_ct | ASCON-128 (v1.2) | 5 | 5 | AUTH_FAIL |
| tamper_ct | Ascon-AEAD128 (SP 800-232) | 5 | 5 | AUTH_FAIL |
| tamper_tag | AES-128-GCM (HW) | 5 | 5 | AUTH_FAIL |
| tamper_tag | AES-128-GCM (SW) | 5 | 5 | AUTH_FAIL |
| tamper_tag | ASCON-128 (v1.2) | 5 | 5 | AUTH_FAIL |
| tamper_tag | Ascon-AEAD128 (SP 800-232) | 5 | 5 | AUTH_FAIL |
| truncated | AES-128-GCM (HW) | 5 | 5 | AUTH_FAIL |
| truncated | AES-128-GCM (SW) | 5 | 5 | AUTH_FAIL |
| truncated | ASCON-128 (v1.2) | 5 | 5 | AUTH_FAIL |
| truncated | Ascon-AEAD128 (SP 800-232) | 5 | 5 | AUTH_FAIL |

Figures: fig_rtt_boxplot.png, fig_crypto_time.png, fig_wire_overhead.png
