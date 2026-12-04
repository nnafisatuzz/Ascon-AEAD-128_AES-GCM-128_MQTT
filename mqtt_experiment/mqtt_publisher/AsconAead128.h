/*
 * AsconAead128.h - Ascon-AEAD128 (NIST SP 800-232) wrapped in the rweather
 * AuthenticatedCipher interface, so that it can be benchmarked and tested with
 * exactly the same harness as ASCON-128 v1.2 and AES-128-GCM.
 *
 * The cryptographic core is the official reference code from
 * https://github.com/ascon/ascon-c (opt32 implementation, public domain / CC0),
 * verified here against all 1,089 official known-answer test vectors.
 */
#ifndef ASCON_AEAD128_H
#define ASCON_AEAD128_H

#include <Arduino.h>
#include <Crypto.h>
#include <AuthenticatedCipher.h>

#define ASCON_AEAD128_MAX_AD 32

class AsconAead128 : public AuthenticatedCipher {
public:
    AsconAead128();
    virtual ~AsconAead128();

    size_t keySize() const;
    size_t ivSize() const;
    size_t tagSize() const;

    bool setKey(const uint8_t *key, size_t len);
    bool setIV(const uint8_t *iv, size_t len);

    void encrypt(uint8_t *output, const uint8_t *input, size_t len);
    void decrypt(uint8_t *output, const uint8_t *input, size_t len);

    void addAuthData(const void *data, size_t len);
    void computeTag(void *tag, size_t len);
    bool checkTag(const void *tag, size_t len);

    void clear();

private:
    uint8_t key_[16];
    uint8_t iv_[16];
    uint8_t ad_[ASCON_AEAD128_MAX_AD];
    uint8_t tag_[16];
    uint8_t adLen_;
};

#endif
