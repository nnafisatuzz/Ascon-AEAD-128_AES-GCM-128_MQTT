// AES128Soft.h - pure-software AES-128 block cipher (encryption direction).
//
// Why this file exists:
//   On ESP32, the rweather "Crypto" library maps its AES128 class to the
//   ESP32 *hardware* AES accelerator (see Crypto/AES.h, CRYPTO_AES_ESP32).
//   To compare ASCON-128 with a *software* AES-128-GCM we need a software
//   AES core. This class implements the classic 32-bit T-table AES
//   (the same design used by the software paths of mbedTLS / OpenSSL) and
//   plugs into rweather's GCM<T> template, so the GCM/GHASH code is
//   identical for the software-AES and hardware-AES variants.
//
// GCM only ever calls encryptBlock(), so decryptBlock() is intentionally
// not implemented (it zeroes the output).
#pragma once

#include <BlockCipher.h>
#include <stdint.h>
#include <stddef.h>

class AES128Soft : public BlockCipher
{
public:
    AES128Soft();
    virtual ~AES128Soft();

    size_t blockSize() const { return 16; }
    size_t keySize() const { return 16; }

    bool setKey(const uint8_t *key, size_t len);
    void encryptBlock(uint8_t *output, const uint8_t *input);
    void decryptBlock(uint8_t *output, const uint8_t *input);
    void clear();

private:
    uint32_t rk[44]; // 11 round keys x 4 words
};
