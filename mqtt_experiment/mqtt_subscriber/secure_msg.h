// secure_msg.h - message format and AEAD wrapper shared by publisher and subscriber.
//
// Wire format of one MQTT message on TOPIC_DATA (all integers little-endian):
//
//   +-------+-----+-----+---------+----------+----------+-------------------+--------------+----------+
//   | magic | ver | alg | profile | record   | reserved | counter           | ciphertext   | tag      |
//   | 1 B   | 1 B | 1 B | 1 B     | 2 B      | 2 B      | 8 B               | = plaintext  | 16 B     |
//   +-------+-----+-----+---------+----------+----------+-------------------+--------------+----------+
//   |<--------------------- 16-byte header, authenticated as AAD ------------->|
//
//   - counter : 64-bit message counter, persisted in NVS, never repeats (also used for replay detection)
//   - nonce   : derived from the counter (ASCON-128: 16 B = 8 zero bytes || counter,
//               AES-GCM: 12 B = 4 zero bytes || counter) -> not transmitted, no extra overhead
//   - alg = ALG_NONE (baseline): header + plaintext, no tag
//
// Encryption happens only on the publisher and decryption only on the subscriber;
// the broker forwards the opaque bytes without any key.
#pragma once

#include <Arduino.h>
#include <Crypto.h>
#include <AES.h>          // on ESP32: AES128 = hardware accelerator
#include <GCM.h>
#include <Ascon128.h>
#include "AES128Soft.h"
#include "AsconAead128.h"   // Ascon-AEAD128, NIST SP 800-232

#define MSG_MAGIC    0xA5
#define MSG_VERSION  1
#define MSG_HEADER   16
#define MSG_TAG      16
#define MSG_MAX_PT   512
#define MSG_MAX_WIRE (MSG_HEADER + MSG_MAX_PT + MSG_TAG)

enum : uint8_t { ALG_NONE = 0, ALG_ASCON128 = 1, ALG_AESGCM_SW = 2, ALG_AESGCM_HW = 3,
                 ALG_ASCON_AEAD128 = 4, ALG_COUNT = 5 };
static const char *const ALG_NAMES[ALG_COUNT] = {"NONE", "ASCON128", "AESGCM_SW", "AESGCM_HW", "ASCON_AEAD128"};

struct MsgHeader {
    uint8_t magic, version, alg, profile;
    uint16_t record, reserved;
    uint64_t counter;
};

static void header_write(uint8_t *p, const MsgHeader &h)
{
    p[0] = h.magic; p[1] = h.version; p[2] = h.alg; p[3] = h.profile;
    p[4] = h.record & 0xFF; p[5] = h.record >> 8;
    p[6] = h.reserved & 0xFF; p[7] = h.reserved >> 8;
    for (int i = 0; i < 8; ++i) p[8 + i] = (uint8_t)(h.counter >> (8 * i));
}

static bool header_read(const uint8_t *p, size_t len, MsgHeader &h)
{
    if (len < MSG_HEADER) return false;
    h.magic = p[0]; h.version = p[1]; h.alg = p[2]; h.profile = p[3];
    h.record = (uint16_t)(p[4] | (p[5] << 8));
    h.reserved = (uint16_t)(p[6] | (p[7] << 8));
    h.counter = 0;
    for (int i = 0; i < 8; ++i) h.counter |= (uint64_t)p[8 + i] << (8 * i);
    return h.magic == MSG_MAGIC && h.version == MSG_VERSION && h.alg < ALG_COUNT && h.profile < 3;
}

class SecureCodec {
public:
    void begin(const uint8_t *key)
    {
        ascon.clear();   ascon.setKey(key, 16);
        asconStd.clear(); asconStd.setKey(key, 16);
        gcmSoft.clear(); gcmSoft.setKey(key, 16);
        gcmHw.clear();   gcmHw.setKey(key, 16);
    }

    // Builds the wire message. Returns wire length; cryptoUs = time of the AEAD operation only.
    size_t seal(uint8_t alg, uint8_t profile, uint16_t record, uint64_t counter,
                const uint8_t *pt, size_t ptLen, uint8_t *wire, double &cryptoUs)
    {
        MsgHeader h{MSG_MAGIC, MSG_VERSION, alg, profile, record, 0, counter};
        header_write(wire, h);
        cryptoUs = 0;
        if (alg == ALG_NONE) {
            memcpy(wire + MSG_HEADER, pt, ptLen);
            return MSG_HEADER + ptLen;
        }
        AuthenticatedCipher *c = cipher(alg);
        size_t ivLen = (alg == ALG_ASCON128 || alg == ALG_ASCON_AEAD128) ? 16 : 12;
        uint8_t nonce[16];
        makeNonce(counter, ivLen, nonce);
        uint32_t t0 = ESP.getCycleCount();
        c->setIV(nonce, ivLen);
        c->addAuthData(wire, MSG_HEADER);
        c->encrypt(wire + MSG_HEADER, pt, ptLen);
        c->computeTag(wire + MSG_HEADER + ptLen, MSG_TAG);
        uint32_t t1 = ESP.getCycleCount();
        cryptoUs = (double)(t1 - t0) / (double)getCpuFrequencyMhz();
        return MSG_HEADER + ptLen + MSG_TAG;
    }

    // Verifies and decrypts. Returns plaintext length, or -1 if authentication fails.
    int open(const MsgHeader &h, const uint8_t *wire, size_t wireLen, uint8_t *pt, double &cryptoUs)
    {
        cryptoUs = 0;
        if (h.alg == ALG_NONE) {
            size_t n = wireLen - MSG_HEADER;
            memcpy(pt, wire + MSG_HEADER, n);
            return (int)n;
        }
        if (wireLen < MSG_HEADER + MSG_TAG) return -1;
        size_t ctLen = wireLen - MSG_HEADER - MSG_TAG;
        AuthenticatedCipher *c = cipher(h.alg);
        size_t ivLen = (h.alg == ALG_ASCON128 || h.alg == ALG_ASCON_AEAD128) ? 16 : 12;
        uint8_t nonce[16];
        makeNonce(h.counter, ivLen, nonce);
        uint32_t t0 = ESP.getCycleCount();
        c->setIV(nonce, ivLen);
        c->addAuthData(wire, MSG_HEADER);
        c->decrypt(pt, wire + MSG_HEADER, ctLen);
        bool ok = c->checkTag(wire + MSG_HEADER + ctLen, MSG_TAG);
        uint32_t t1 = ESP.getCycleCount();
        cryptoUs = (double)(t1 - t0) / (double)getCpuFrequencyMhz();
        if (!ok) {
            memset(pt, 0, ctLen); // never release unauthenticated plaintext
            return -1;
        }
        return (int)ctLen;
    }

private:
    Ascon128 ascon;
    AsconAead128 asconStd;
    GCM<AES128Soft> gcmSoft;
    GCM<AES128> gcmHw;

    AuthenticatedCipher *cipher(uint8_t alg)
    {
        if (alg == ALG_ASCON128) return &ascon;
        if (alg == ALG_ASCON_AEAD128) return &asconStd;
        if (alg == ALG_AESGCM_SW) return &gcmSoft;
        return &gcmHw;
    }

    static void makeNonce(uint64_t counter, size_t ivLen, uint8_t *nonce)
    {
        memset(nonce, 0, 16);
        for (int i = 0; i < 8; ++i) nonce[ivLen - 8 + i] = (uint8_t)(counter >> (8 * i));
    }
};
