/*
 * mqtt_publisher.ino  -  ESP32 PUBLISHER (encryption happens here)
 * ------------------------------------------------------------------
 * Replays eVED-derived vehicle telemetry (telemetry_data.h) over MQTT:
 *
 *   ESP32 publisher --(encrypt)--> Raspberry Pi Mosquitto broker --(forward ciphertext)--> ESP32 subscriber (decrypt)
 *
 * Schedule: REPETITIONS x 4 algorithms (NONE, ASCON-128, AES-GCM software, AES-GCM hardware)
 *           x 3 payload profiles (compact, standard, extended) x MESSAGES_PER_BLOCK messages.
 *           Algorithm order is rotated in every repetition.
 *
 * Measures per message:
 *   - encryption time (AEAD operation only)
 *   - wire size (header + ciphertext + tag)
 *   - broker round-trip time: the publisher also subscribes to its own topic, so
 *     publish -> broker -> back is timed with ONE clock (no clock synchronisation needed)
 *
 * Serial output (115200): lines starting with PUB, RTT, BLOCK, ENV. Capture with tools/capture_serial.py.
 * Libraries: PubSubClient (Nick O'Leary), Crypto + CryptoLW (rweather). Board: ESP32 Dev Module.
 * Edit mqtt_config.h first (Wi-Fi and Raspberry Pi IP).
 */
#include <WiFi.h>
#include <PubSubClient.h>
#include <Preferences.h>
#include "mqtt_config.h"
#include "secure_msg.h"
#include "telemetry_data.h"

#define PROFILES 3
#define RTT_SLOTS 1024

WiFiClient net;
PubSubClient mqtt(net);
SecureCodec codec;

static uint64_t nextCounter = 0, reservedUntil = 0;
static uint32_t runId = 0;
static int64_t sentAtUs[RTT_SLOTS];
static uint64_t sentCounter[RTT_SLOTS];
static uint8_t wireBuf[MSG_MAX_WIRE];
static long rttReceived = 0;

// ---------- persistent, never-repeating message counter (nonce source) ----------
#define COUNTER_BLOCK 10000
static void counterInit()
{
    Preferences p;
    p.begin("mqttpub", false);
    runId = p.getUInt("run", 0) + 1;
    uint64_t reserved = p.getULong64("reserved", 0);
    nextCounter = reserved + 1;                 // skip everything reserved by earlier boots
    reservedUntil = reserved + COUNTER_BLOCK;
    p.putUInt("run", runId);
    p.putULong64("reserved", reservedUntil);
    p.end();
}

static uint64_t counterNext()
{
    if (nextCounter > reservedUntil) {          // reserve the next block before using it
        Preferences p;
        p.begin("mqttpub", false);
        reservedUntil += COUNTER_BLOCK;
        p.putULong64("reserved", reservedUntil);
        p.end();
    }
    return nextCounter++;
}

// ---------- MQTT ----------
static void onMessage(char *topic, byte *payload, unsigned int length)
{
    int64_t now = esp_timer_get_time();
    if (strcmp(topic, TOPIC_DATA) != 0) return;
    MsgHeader h;
    if (!header_read(payload, length, h)) return;
    uint32_t slot = (uint32_t)(h.counter % RTT_SLOTS);
    if (sentCounter[slot] == h.counter && sentAtUs[slot] > 0) {
        Serial.printf("RTT,%lu,%llu,%lld\n", (unsigned long)runId, (unsigned long long)h.counter,
                      (long long)(now - sentAtUs[slot]));
        sentAtUs[slot] = 0;
        ++rttReceived;
    }
}

static void ensureConnected()
{
    if (WiFi.status() != WL_CONNECTED) {
        Serial.printf("# connecting Wi-Fi %s", WIFI_SSID);
        WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
        while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
        Serial.printf("\n# Wi-Fi OK, ip=%s rssi=%d dBm\n", WiFi.localIP().toString().c_str(), WiFi.RSSI());
    }
    while (!mqtt.connected()) {
        Serial.printf("# connecting MQTT %s:%d ... ", MQTT_HOST, MQTT_PORT);
        String id = "tj-publisher-" + String((uint32_t)ESP.getEfuseMac(), HEX);
        if (mqtt.connect(id.c_str())) {
            net.setNoDelay(true);                // disable Nagle: send each MQTT message immediately
            mqtt.subscribe(TOPIC_DATA);          // loopback for round-trip time
            Serial.println("OK");
        } else {
            Serial.printf("failed rc=%d, retry in 3 s\n", mqtt.state());
            delay(3000);
        }
    }
}

static void pumpFor(uint32_t ms)
{
    uint32_t start = millis();
    do {
        ensureConnected();
        mqtt.loop();
        delay(1);
    } while (millis() - start < ms);
}

static void control(const char *text)
{
    ensureConnected();
    mqtt.publish(TOPIC_CTRL, text);
    Serial.printf("# CTRL %s\n", text);
}

// ---------- one block ----------
static void runBlock(int rep, uint8_t alg, uint8_t profile)
{
    char ctrl[96];
    snprintf(ctrl, sizeof(ctrl), "BLOCK_START run=%lu rep=%d alg=%s profile=%s n=%d",
             (unsigned long)runId, rep, ALG_NAMES[alg], TELEMETRY_PROFILE_NAMES[profile], MESSAGES_PER_BLOCK);
    control(ctrl);
    pumpFor(500);

    long pubFail = 0;
    int64_t nextSend = esp_timer_get_time();
    for (int i = 0; i < MESSAGES_PER_BLOCK; ++i) {
        uint16_t record = (uint16_t)(i % TELEMETRY_RECORDS);
        const char *json = TELEMETRY_PROFILES[profile][record];
        size_t ptLen = strlen(json);
        uint64_t counter = counterNext();

        double encUs;
        size_t wireLen = codec.seal(alg, profile, record, counter, (const uint8_t *)json, ptLen, wireBuf, encUs);

        ensureConnected();
        uint32_t slot = (uint32_t)(counter % RTT_SLOTS);
        sentCounter[slot] = counter;
        sentAtUs[slot] = esp_timer_get_time();
        bool ok = mqtt.publish(TOPIC_DATA, wireBuf, wireLen);
        if (!ok) { ++pubFail; sentAtUs[slot] = 0; }

        Serial.printf("PUB,%lu,%d,%s,%s,%llu,%u,%u,%u,%.4f,%d,%d\n", (unsigned long)runId, rep, ALG_NAMES[alg],
                      TELEMETRY_PROFILE_NAMES[profile], (unsigned long long)counter, (unsigned)record,
                      (unsigned)ptLen, (unsigned)wireLen, encUs, ok ? 1 : 0, WiFi.RSSI());

        nextSend += (int64_t)SEND_INTERVAL_MS * 1000;
        while (esp_timer_get_time() < nextSend) {   // keep servicing MQTT while waiting
            mqtt.loop();
            delay(1);
        }
    }
    pumpFor(1500);                                   // collect late loopback messages
    Serial.printf("BLOCK,%lu,%d,%s,%s,%d,%ld\n", (unsigned long)runId, rep, ALG_NAMES[alg],
                  TELEMETRY_PROFILE_NAMES[profile], MESSAGES_PER_BLOCK, pubFail);
    snprintf(ctrl, sizeof(ctrl), "BLOCK_END run=%lu rep=%d alg=%s profile=%s",
             (unsigned long)runId, rep, ALG_NAMES[alg], TELEMETRY_PROFILE_NAMES[profile]);
    control(ctrl);
}

void setup()
{
    Serial.begin(115200);
    delay(1500);
    Serial.println("# BEGIN mqtt_publisher v1.0");
    counterInit();
    codec.begin(AEAD_KEY);
    memset(sentAtUs, 0, sizeof(sentAtUs));

    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false);                             // no modem sleep -> stable latency
    mqtt.setServer(MQTT_HOST, MQTT_PORT);
    mqtt.setBufferSize(MSG_MAX_WIRE + 64);
    mqtt.setCallback(onMessage);
    ensureConnected();

    Serial.printf("ENV,role,publisher\nENV,run_id,%lu\nENV,chip,%s\nENV,cpu_mhz,%lu\n", (unsigned long)runId,
                  ESP.getChipModel(), (unsigned long)getCpuFrequencyMhz());
    Serial.printf("ENV,sdk,%s\nENV,broker,%s\nENV,first_counter,%llu\n", ESP.getSdkVersion(), MQTT_HOST,
                  (unsigned long long)nextCounter);
    Serial.printf("ENV,messages_per_block,%d\nENV,send_interval_ms,%d\nENV,repetitions,%d\nENV,records,%d\n",
                  MESSAGES_PER_BLOCK, SEND_INTERVAL_MS, REPETITIONS, TELEMETRY_RECORDS);
    Serial.printf("ENV,wifi_rssi_start,%d\n", WiFi.RSSI());
    Serial.println("PUBHDR,run,rep,alg,profile,counter,record,plaintext_bytes,wire_bytes,enc_us,publish_ok,rssi");
    Serial.println("RTTHDR,run,counter,rtt_us");

    for (int s = START_DELAY_S; s > 0; --s) {
        Serial.printf("# starting in %d s\n", s);
        pumpFor(1000);
    }
    char ctrl[64];
    snprintf(ctrl, sizeof(ctrl), "RUN_START run=%lu", (unsigned long)runId);
    control(ctrl);

    for (int rep = 1; rep <= REPETITIONS; ++rep) {
        for (int k = 0; k < ALG_COUNT; ++k) {
            uint8_t alg = (uint8_t)((k + rep - 1) % ALG_COUNT);   // rotate order each repetition
            for (uint8_t profile = 0; profile < PROFILES; ++profile)
                runBlock(rep, alg, profile);
        }
    }

    snprintf(ctrl, sizeof(ctrl), "RUN_END run=%lu", (unsigned long)runId);
    control(ctrl);
    pumpFor(2000);
    Serial.printf("ENV,rtt_received,%ld\nENV,last_counter,%llu\n", rttReceived, (unsigned long long)(nextCounter - 1));
    Serial.println("# END");
}

void loop()
{
    mqtt.loop();
    delay(10);
}
