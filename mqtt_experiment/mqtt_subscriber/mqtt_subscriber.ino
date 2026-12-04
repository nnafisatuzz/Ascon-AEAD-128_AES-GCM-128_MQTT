/*
 * mqtt_subscriber.ino  -  ESP32 SUBSCRIBER (decryption happens here)
 * ------------------------------------------------------------------
 * Receives messages forwarded by the Raspberry Pi broker, then for each message:
 *   1. parses the 16-byte header (authenticated as associated data)
 *   2. verifies the tag and decrypts (ASCON-128 / AES-GCM SW / AES-GCM HW) - timed
 *   3. rejects replays (message counter must strictly increase)
 *   4. checks the recovered JSON is byte-identical to the original dataset record
 *
 * Serial output (115200): SUB lines per message, SUMMARY lines per block.
 * Start this board BEFORE the publisher. Edit mqtt_config.h first.
 */
#include <WiFi.h>
#include <PubSubClient.h>
#include "mqtt_config.h"
#include "secure_msg.h"
#include "telemetry_data.h"

WiFiClient net;
PubSubClient mqtt(net);
SecureCodec codec;

static uint64_t lastAcceptedCounter = 0;
static uint8_t plainBuf[MSG_MAX_PT + 1];
static bool runEnded = false;

struct BlockStats {
    long received, ok, authFail, replay, malformed, mismatch;
    uint64_t firstCounter, lastCounter;
    void reset() { memset(this, 0, sizeof(*this)); }
} stats;

enum Status { ST_OK, ST_AUTH_FAIL, ST_REPLAY, ST_MALFORMED };
static const char *STATUS_NAMES[] = {"OK", "AUTH_FAIL", "REPLAY", "MALFORMED"};

static void handleData(const byte *payload, unsigned int length)
{
    int64_t rxUs = esp_timer_get_time();
    MsgHeader h;
    Status st = ST_OK;
    double decUs = 0;
    int ptLen = -1;
    bool match = false;
    ++stats.received;

    if (length > MSG_MAX_WIRE || !header_read(payload, length, h)) {
        st = ST_MALFORMED;
        ++stats.malformed;
        Serial.printf("SUB,%lld,-,-,-,-,%u,-1,0,%s,0\n", (long long)(rxUs / 1000), length, STATUS_NAMES[st]);
        return;
    }

    ptLen = codec.open(h, payload, length, plainBuf, decUs);
    if (ptLen < 0) {
        st = ST_AUTH_FAIL;                          // tampered, forged, wrong key/topic binding
        ++stats.authFail;
    } else if (h.counter <= lastAcceptedCounter) {
        st = ST_REPLAY;                             // authentic but old -> replay
        ++stats.replay;
    } else {
        lastAcceptedCounter = h.counter;
        ++stats.ok;
        if (h.record < TELEMETRY_RECORDS) {
            const char *orig = TELEMETRY_PROFILES[h.profile][h.record];
            match = (size_t)ptLen == strlen(orig) && memcmp(plainBuf, orig, ptLen) == 0;
        }
        if (!match) ++stats.mismatch;
        if (stats.firstCounter == 0) stats.firstCounter = h.counter;
        stats.lastCounter = h.counter;
    }

    Serial.printf("SUB,%lld,%s,%s,%llu,%u,%u,%d,%.4f,%s,%d\n", (long long)(rxUs / 1000), ALG_NAMES[h.alg],
                  TELEMETRY_PROFILE_NAMES[h.profile], (unsigned long long)h.counter, (unsigned)h.record,
                  length, ptLen, decUs, STATUS_NAMES[st], match ? 1 : 0);
}

static void handleControl(const byte *payload, unsigned int length)
{
    char text[128];
    unsigned int n = length < sizeof(text) - 1 ? length : sizeof(text) - 1;
    memcpy(text, payload, n);
    text[n] = 0;
    Serial.printf("# CTRL %s\n", text);
    if (strncmp(text, "BLOCK_START", 11) == 0) {
        stats.reset();
    } else if (strncmp(text, "BLOCK_END", 9) == 0) {
        Serial.printf("SUMMARY,%s,received=%ld,ok=%ld,auth_fail=%ld,replay=%ld,malformed=%ld,mismatch=%ld\n",
                      text + 10, stats.received, stats.ok, stats.authFail, stats.replay, stats.malformed, stats.mismatch);
    } else if (strncmp(text, "RUN_END", 7) == 0) {
        runEnded = true;
    }
}

static void onMessage(char *topic, byte *payload, unsigned int length)
{
    if (strcmp(topic, TOPIC_DATA) == 0) handleData(payload, length);
    else if (strcmp(topic, TOPIC_CTRL) == 0) handleControl(payload, length);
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
        String id = "tj-subscriber-" + String((uint32_t)ESP.getEfuseMac(), HEX);
        if (mqtt.connect(id.c_str())) {
            net.setNoDelay(true);                // disable Nagle: send each MQTT message immediately
            mqtt.subscribe(TOPIC_DATA);
            mqtt.subscribe(TOPIC_CTRL);
            Serial.println("OK");
        } else {
            Serial.printf("failed rc=%d, retry in 3 s\n", mqtt.state());
            delay(3000);
        }
    }
}

void setup()
{
    Serial.begin(115200);
    delay(1500);
    Serial.println("# BEGIN mqtt_subscriber v1.0");
    codec.begin(AEAD_KEY);
    stats.reset();
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false);
    mqtt.setServer(MQTT_HOST, MQTT_PORT);
    mqtt.setBufferSize(MSG_MAX_WIRE + 64);
    mqtt.setCallback(onMessage);
    ensureConnected();
    Serial.printf("ENV,role,subscriber\nENV,chip,%s\nENV,cpu_mhz,%lu\nENV,sdk,%s\nENV,broker,%s\nENV,wifi_rssi_start,%d\n",
                  ESP.getChipModel(), (unsigned long)getCpuFrequencyMhz(), ESP.getSdkVersion(), MQTT_HOST, WiFi.RSSI());
    Serial.println("SUBHDR,rx_ms,alg,profile,counter,record,wire_bytes,plaintext_bytes,dec_us,status,json_match");
    Serial.println("# waiting for publisher...");
}

void loop()
{
    ensureConnected();
    mqtt.loop();
    if (runEnded) {
        Serial.printf("ENV,wifi_rssi_end,%d\n", WiFi.RSSI());
        Serial.println("# END");
        runEnded = false;
    }
    delay(1);
}
