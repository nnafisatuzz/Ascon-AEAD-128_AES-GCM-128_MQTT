#include "AsconAead128.h"
#include <string.h>

extern "C" {
#include "ascon.h"
int ascon_aead_decrypt_tag(uint8_t *m, uint8_t *t, const uint8_t *c, uint64_t clen,
                           const uint8_t *ad, uint64_t adlen,
                           const uint8_t *npub, const uint8_t *k);
}

AsconAead128::AsconAead128() : adLen_(0)
{
    memset(key_, 0, sizeof(key_));
    memset(iv_, 0, sizeof(iv_));
    memset(ad_, 0, sizeof(ad_));
    memset(tag_, 0, sizeof(tag_));
}

AsconAead128::~AsconAead128()
{
    clear();
}

size_t AsconAead128::keySize() const { return 16; }
size_t AsconAead128::ivSize() const  { return 16; }   // SP 800-232 uses a 128-bit nonce
size_t AsconAead128::tagSize() const { return 16; }

bool AsconAead128::setKey(const uint8_t *key, size_t len)
{
    if (len != 16) return false;
    memcpy(key_, key, 16);
    return true;
}

bool AsconAead128::setIV(const uint8_t *iv, size_t len)
{
    if (len != 16) return false;
    memcpy(iv_, iv, 16);
    adLen_ = 0;                 // a new nonce starts a new message
    return true;
}

void AsconAead128::addAuthData(const void *data, size_t len)
{
    if (len > ASCON_AEAD128_MAX_AD) len = ASCON_AEAD128_MAX_AD;
    memcpy(ad_, data, len);
    adLen_ = (uint8_t)len;
}

void AsconAead128::encrypt(uint8_t *output, const uint8_t *input, size_t len)
{
    ascon_aead_encrypt(tag_, output, input, (uint64_t)len, ad_, (uint64_t)adLen_, iv_, key_);
}

void AsconAead128::decrypt(uint8_t *output, const uint8_t *input, size_t len)
{
    ascon_aead_decrypt_tag(output, tag_, input, (uint64_t)len, ad_, (uint64_t)adLen_, iv_, key_);
}

void AsconAead128::computeTag(void *tag, size_t len)
{
    if (len > 16) len = 16;
    memcpy(tag, tag_, len);
}

bool AsconAead128::checkTag(const void *tag, size_t len)
{
    if (len > 16) return false;
    uint8_t diff = 0;
    const uint8_t *t = (const uint8_t *)tag;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(t[i] ^ tag_[i]);
    return diff == 0;           // constant time
}

void AsconAead128::clear()
{
    memset(key_, 0, sizeof(key_));
    memset(iv_, 0, sizeof(iv_));
    memset(ad_, 0, sizeof(ad_));
    memset(tag_, 0, sizeof(tag_));
    adLen_ = 0;
}
