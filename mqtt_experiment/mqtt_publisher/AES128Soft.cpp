// AES128Soft.cpp - see AES128Soft.h
#include "AES128Soft.h"
#include "aes128_soft_tables.h"
#include <string.h>

#define GET32(p) (((uint32_t)(p)[0] << 24) | ((uint32_t)(p)[1] << 16) | \
                  ((uint32_t)(p)[2] << 8) | (uint32_t)(p)[3])
#define PUT32(p, v) do { (p)[0] = (uint8_t)((v) >> 24); (p)[1] = (uint8_t)((v) >> 16); \
                         (p)[2] = (uint8_t)((v) >> 8);  (p)[3] = (uint8_t)(v); } while (0)

static const uint32_t RCON[10] = {
    0x01000000UL, 0x02000000UL, 0x04000000UL, 0x08000000UL, 0x10000000UL,
    0x20000000UL, 0x40000000UL, 0x80000000UL, 0x1B000000UL, 0x36000000UL
};

AES128Soft::AES128Soft() { memset(rk, 0, sizeof(rk)); }
AES128Soft::~AES128Soft() { clear(); }

bool AES128Soft::setKey(const uint8_t *key, size_t len)
{
    if (len != 16)
        return false;
    for (int i = 0; i < 4; ++i)
        rk[i] = GET32(key + 4 * i);
    for (int i = 4; i < 44; ++i) {
        uint32_t t = rk[i - 1];
        if ((i % 4) == 0) {
            t = ((uint32_t)AES_SBOX[(t >> 16) & 0xFF] << 24) |
                ((uint32_t)AES_SBOX[(t >> 8) & 0xFF] << 16) |
                ((uint32_t)AES_SBOX[t & 0xFF] << 8) |
                ((uint32_t)AES_SBOX[(t >> 24) & 0xFF]);
            t ^= RCON[i / 4 - 1];
        }
        rk[i] = rk[i - 4] ^ t;
    }
    return true;
}

void AES128Soft::encryptBlock(uint8_t *output, const uint8_t *input)
{
    uint32_t s0 = GET32(input) ^ rk[0];
    uint32_t s1 = GET32(input + 4) ^ rk[1];
    uint32_t s2 = GET32(input + 8) ^ rk[2];
    uint32_t s3 = GET32(input + 12) ^ rk[3];
    uint32_t t0, t1, t2, t3;
    const uint32_t *k = rk + 4;

    for (int round = 1; round < 10; ++round, k += 4) {
        t0 = AES_T0[s0 >> 24] ^ AES_T1[(s1 >> 16) & 0xFF] ^ AES_T2[(s2 >> 8) & 0xFF] ^ AES_T3[s3 & 0xFF] ^ k[0];
        t1 = AES_T0[s1 >> 24] ^ AES_T1[(s2 >> 16) & 0xFF] ^ AES_T2[(s3 >> 8) & 0xFF] ^ AES_T3[s0 & 0xFF] ^ k[1];
        t2 = AES_T0[s2 >> 24] ^ AES_T1[(s3 >> 16) & 0xFF] ^ AES_T2[(s0 >> 8) & 0xFF] ^ AES_T3[s1 & 0xFF] ^ k[2];
        t3 = AES_T0[s3 >> 24] ^ AES_T1[(s0 >> 16) & 0xFF] ^ AES_T2[(s1 >> 8) & 0xFF] ^ AES_T3[s2 & 0xFF] ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }

    // Final round: SubBytes + ShiftRows + AddRoundKey (no MixColumns).
    t0 = ((uint32_t)AES_SBOX[s0 >> 24] << 24) ^ ((uint32_t)AES_SBOX[(s1 >> 16) & 0xFF] << 16) ^
         ((uint32_t)AES_SBOX[(s2 >> 8) & 0xFF] << 8) ^ (uint32_t)AES_SBOX[s3 & 0xFF] ^ k[0];
    t1 = ((uint32_t)AES_SBOX[s1 >> 24] << 24) ^ ((uint32_t)AES_SBOX[(s2 >> 16) & 0xFF] << 16) ^
         ((uint32_t)AES_SBOX[(s3 >> 8) & 0xFF] << 8) ^ (uint32_t)AES_SBOX[s0 & 0xFF] ^ k[1];
    t2 = ((uint32_t)AES_SBOX[s2 >> 24] << 24) ^ ((uint32_t)AES_SBOX[(s3 >> 16) & 0xFF] << 16) ^
         ((uint32_t)AES_SBOX[(s0 >> 8) & 0xFF] << 8) ^ (uint32_t)AES_SBOX[s1 & 0xFF] ^ k[2];
    t3 = ((uint32_t)AES_SBOX[s3 >> 24] << 24) ^ ((uint32_t)AES_SBOX[(s0 >> 16) & 0xFF] << 16) ^
         ((uint32_t)AES_SBOX[(s1 >> 8) & 0xFF] << 8) ^ (uint32_t)AES_SBOX[s2 & 0xFF] ^ k[3];
    PUT32(output, t0);
    PUT32(output + 4, t1);
    PUT32(output + 8, t2);
    PUT32(output + 12, t3);
}

void AES128Soft::decryptBlock(uint8_t *output, const uint8_t *input)
{
    (void)input;
    memset(output, 0, 16); // not needed by GCM (see header)
}

void AES128Soft::clear()
{
    memset(rk, 0, sizeof(rk));
}
