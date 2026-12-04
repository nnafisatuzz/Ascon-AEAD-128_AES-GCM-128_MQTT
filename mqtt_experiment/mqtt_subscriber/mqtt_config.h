// mqtt_config.h - EDIT THIS FILE (same values in the publisher AND subscriber folders)
#pragma once

// ---- Network ----
#define WIFI_SSID      ""           // Wi-Fi name (same network as the Raspberry Pi)
#define WIFI_PASSWORD  "" // Wi-Fi password
#define MQTT_HOST      ""   // Raspberry Pi 5 (mqqt-broker)
#define MQTT_PORT      1883

// ---- Topics ----
#define TOPIC_DATA     "tj/telemetry"   // encrypted telemetry
#define TOPIC_CTRL     "tj/control"     // experiment control messages (plain text)

// ---- Experiment schedule (publisher) ----
#define MESSAGES_PER_BLOCK   300        // messages per (algorithm, payload profile) block
#define SEND_INTERVAL_MS     100        // 100 ms = 10 messages per second
#define REPETITIONS          3          // whole schedule repeated, algorithm order rotated each time
#define START_DELAY_S        15         // countdown before the run starts (start the subscriber first)

// ---- Pre-shared 128-bit key (same on both devices) ----
static const uint8_t AEAD_KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
