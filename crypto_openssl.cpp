// Competitive VC - encryption helpers for Linux (OpenSSL). Same API and same wire format as crypto.cpp
// (which uses Windows' CNG): P-256 key agreement, AES-256-GCM, ECDSA P-256 signatures, SHA-256.

#include "crypto.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstring>

namespace tvccrypto {

bool randomBytes(uint8_t* out, size_t n) { return RAND_bytes(out, static_cast<int>(n)) == 1; }

std::string toHex(const uint8_t* p, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(hx[p[i] >> 4]);
        s.push_back(hx[p[i] & 15]);
    }
    return s;
}

bool fromHex(const std::string& hex, Bytes& out) {
    if (hex.size() % 2) return false;
    out.clear();
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int a = nib(hex[i]), b = nib(hex[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<uint8_t>(a * 16 + b));
    }
    return true;
}

void audioNonce(uint32_t senderId, uint64_t counter, uint8_t nonce[kNonceBytes]) {
    std::memcpy(nonce, &senderId, 4);
    std::memcpy(nonce + 4, &counter, 8);
}

Bytes sha256(const uint8_t* p, size_t n) {
    Bytes out(32);
    uint8_t dummy = 0;
    SHA256(n ? p : &dummy, n, out.data());
    return out;
}

std::string identityId(const Bytes& pub) {
    Bytes h = sha256(pub.data(), pub.size());
    return toHex(h.data(), 16);
}

// ---------------------------------------------------------------------------
struct Aead::Impl {
    uint8_t key[kKeyBytes] = {};
    bool has = false;
};

Aead::Aead() : p_(new Impl) {}
Aead::~Aead() = default;
bool Aead::ready() const { return p_->has; }

bool Aead::setKey(const uint8_t key[kKeyBytes]) {
    std::memcpy(p_->key, key, kKeyBytes);
    p_->has = true;
    return true;
}

bool Aead::seal(const uint8_t nonce[kNonceBytes], const uint8_t* aad, size_t aadLen,
                const uint8_t* plain, size_t n, uint8_t* out) {
    if (!p_->has) return false;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c) return false;
    bool ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, kNonceBytes, nullptr) == 1 &&
              EVP_EncryptInit_ex(c, nullptr, nullptr, p_->key, nonce) == 1;
    int len = 0;
    if (ok && aadLen) ok = EVP_EncryptUpdate(c, nullptr, &len, aad, static_cast<int>(aadLen)) == 1;
    if (ok && n) ok = EVP_EncryptUpdate(c, out, &len, plain, static_cast<int>(n)) == 1;
    if (ok) ok = EVP_EncryptFinal_ex(c, out + n, &len) == 1;
    if (ok) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, kTagBytes, out + n) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

bool Aead::open(const uint8_t nonce[kNonceBytes], const uint8_t* aad, size_t aadLen,
                const uint8_t* in, size_t inLen, uint8_t* out) {
    if (!p_->has || inLen < kTagBytes) return false;
    size_t n = inLen - kTagBytes;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c) return false;
    bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, kNonceBytes, nullptr) == 1 &&
              EVP_DecryptInit_ex(c, nullptr, nullptr, p_->key, nonce) == 1;
    int len = 0;
    if (ok && aadLen) ok = EVP_DecryptUpdate(c, nullptr, &len, aad, static_cast<int>(aadLen)) == 1;
    uint8_t dummy = 0;
    if (ok && n) ok = EVP_DecryptUpdate(c, out, &len, in, static_cast<int>(n)) == 1;
    if (ok) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, kTagBytes, const_cast<uint8_t*>(in + n)) == 1;
    if (ok) ok = EVP_DecryptFinal_ex(c, n ? out + n : &dummy, &len) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

// ---------------------------------------------------------------------------
namespace {

// A P-256 public key from 64 raw bytes (X then Y); nullptr if the point is not on the curve
EVP_PKEY* publicFromRaw(const Bytes& raw64) {
    if (raw64.size() != 64) return nullptr;
    uint8_t point[65];
    point[0] = 4;
    std::memcpy(point + 1, raw64.data(), 64);
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    if (!bld) return nullptr;
    OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
    OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point));
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    OSSL_PARAM_BLD_free(bld);
    if (!params) return nullptr;
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (ctx && EVP_PKEY_fromdata_init(ctx) == 1) {
        if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) key = nullptr;
    }
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    if (key) {
        EVP_PKEY_CTX* check = EVP_PKEY_CTX_new(key, nullptr);
        bool good = check && EVP_PKEY_public_check(check) == 1;
        EVP_PKEY_CTX_free(check);
        if (!good) { EVP_PKEY_free(key); key = nullptr; }
    }
    return key;
}

Bytes rawPublic(EVP_PKEY* key) {
    uint8_t buf[65];
    size_t len = 0;
    if (!key || EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof(buf), &len) != 1 || len != 65 || buf[0] != 4)
        return {};
    return Bytes(buf + 1, buf + 65);
}

EVP_PKEY* generateP256() { return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"); }

}  // namespace

struct Ecdh::Impl {
    EVP_PKEY* priv = nullptr;
};

Ecdh::Ecdh() : p_(new Impl) {}
Ecdh::~Ecdh() { if (p_->priv) EVP_PKEY_free(p_->priv); }

bool Ecdh::generate() {
    if (p_->priv) EVP_PKEY_free(p_->priv);
    p_->priv = generateP256();
    return p_->priv != nullptr;
}

Bytes Ecdh::publicKey() const { return rawPublic(p_->priv); }

namespace {
bool sharedSecret(EVP_PKEY* priv, const Bytes& peer, uint8_t z[32]) {
    EVP_PKEY* pub = publicFromRaw(peer);
    if (!priv || !pub) { if (pub) EVP_PKEY_free(pub); return false; }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    size_t len = 32;
    bool ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, pub) == 1 &&
              EVP_PKEY_derive(ctx, z, &len) == 1 && len == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);
    return ok;
}
}  // namespace

// The key is SHA-256 of the shared X coordinate (big-endian), which is what Windows' CNG hands to its hash KDF
bool Ecdh::derive(const Bytes& peer, uint8_t key[kKeyBytes]) {
    uint8_t z[32];
    if (!sharedSecret(p_->priv, peer, z)) return false;
    Bytes h = sha256(z, 32);
    std::memcpy(key, h.data(), kKeyBytes);
    return true;
}

bool Ecdh::deriveAlt(const Bytes& peer, uint8_t key[kKeyBytes]) {
    uint8_t z[32];
    if (!sharedSecret(p_->priv, peer, z)) return false;
    std::reverse(z, z + 32);
    Bytes h = sha256(z, 32);
    std::memcpy(key, h.data(), kKeyBytes);
    return true;
}

// ---------------------------------------------------------------------------
namespace {
// ECDSA signature: Windows uses r then s (32 bytes each); OpenSSL wants DER
bool rawToDer(const Bytes& sig64, Bytes& der) {
    BIGNUM* r = BN_bin2bn(sig64.data(), 32, nullptr);
    BIGNUM* s = BN_bin2bn(sig64.data() + 32, 32, nullptr);
    ECDSA_SIG* sig = ECDSA_SIG_new();
    if (!r || !s || !sig || ECDSA_SIG_set0(sig, r, s) != 1) {
        BN_free(r); BN_free(s); ECDSA_SIG_free(sig);
        return false;
    }
    int len = i2d_ECDSA_SIG(sig, nullptr);
    if (len <= 0) { ECDSA_SIG_free(sig); return false; }
    der.resize(static_cast<size_t>(len));
    uint8_t* p = der.data();
    i2d_ECDSA_SIG(sig, &p);
    ECDSA_SIG_free(sig);
    return true;
}

bool derToRaw(const uint8_t* der, size_t len, Bytes& sig64) {
    const uint8_t* p = der;
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(len));
    if (!sig) return false;
    const BIGNUM *r, *s;
    ECDSA_SIG_get0(sig, &r, &s);
    sig64.assign(64, 0);
    bool ok = BN_bn2binpad(r, sig64.data(), 32) == 32 && BN_bn2binpad(s, sig64.data() + 32, 32) == 32;
    ECDSA_SIG_free(sig);
    return ok;
}
}  // namespace

bool verifySignature(const Bytes& pub, const Bytes& hash, const Bytes& sig) {
    if (pub.size() != 64 || hash.size() != 32 || sig.size() != 64) return false;
    Bytes der;
    if (!rawToDer(sig, der)) return false;
    EVP_PKEY* key = publicFromRaw(pub);
    if (!key) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
    bool ok = ctx && EVP_PKEY_verify_init(ctx) == 1 && EVP_PKEY_verify(ctx, der.data(), der.size(), hash.data(), hash.size()) == 1;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

struct Identity::Impl {
    EVP_PKEY* key = nullptr;
};

Identity::Identity() : p_(new Impl) {}
Identity::~Identity() { if (p_->key) EVP_PKEY_free(p_->key); }

bool Identity::generate() {
    if (p_->key) EVP_PKEY_free(p_->key);
    p_->key = generateP256();
    return p_->key != nullptr;
}

bool Identity::load(const Bytes& blob96) {
    if (blob96.size() != 96) return false;
    uint8_t point[65];
    point[0] = 4;
    std::memcpy(point + 1, blob96.data(), 64);
    BIGNUM* d = BN_bin2bn(blob96.data() + 64, 32, nullptr);
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* params = nullptr;
    if (bld && d) {
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point));
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d);
        params = OSSL_PARAM_BLD_to_param(bld);
    }
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    bool ok = params && ctx && EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) == 1;
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(d);
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return false;
    if (p_->key) EVP_PKEY_free(p_->key);
    p_->key = key;
    return true;
}

Bytes Identity::publicKey() const { return rawPublic(p_->key); }

Bytes Identity::exportPrivate() const {
    Bytes pub = publicKey();
    BIGNUM* d = nullptr;
    if (pub.size() != 64 || !p_->key || EVP_PKEY_get_bn_param(p_->key, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1) return {};
    Bytes out = pub;
    out.resize(96);
    bool ok = BN_bn2binpad(d, out.data() + 64, 32) == 32;
    BN_clear_free(d);
    return ok ? out : Bytes{};
}

bool Identity::sign(const Bytes& hash, Bytes& sig64) const {
    if (!p_->key || hash.size() != 32) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(p_->key, nullptr);
    uint8_t der[80];
    size_t len = sizeof(der);
    bool ok = ctx && EVP_PKEY_sign_init(ctx) == 1 && EVP_PKEY_sign(ctx, der, &len, hash.data(), hash.size()) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok && derToRaw(der, len, sig64);
}

// ---------------------------------------------------------------------------
SecureStream::SecureStream(bool isServer) : server_(isServer) {}

bool SecureStream::setKey(const uint8_t key[kKeyBytes]) { return aead_.setKey(key); }

namespace {
void streamNonce(bool fromServer, uint64_t counter, uint8_t nonce[kNonceBytes]) {
    std::memset(nonce, 0, kNonceBytes);
    nonce[0] = fromServer ? 1 : 0;
    std::memcpy(nonce + 4, &counter, 8);
}
}  // namespace

bool SecureStream::sendMessage(SOCKET s, const std::string& msg) {
    if (msg.size() > 8000) return false;
    std::lock_guard<std::mutex> l(sendMtx_);   // the counter and the bytes on the wire must stay in the same order
    std::vector<uint8_t> frame(2 + msg.size() + kTagBytes);
    uint16_t len = static_cast<uint16_t>(msg.size() + kTagBytes);
    frame[0] = static_cast<uint8_t>(len >> 8);
    frame[1] = static_cast<uint8_t>(len & 0xFF);
    uint8_t nonce[kNonceBytes];
    streamNonce(server_, sendCounter_++, nonce);
    if (!aead_.seal(nonce, frame.data(), 2, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), frame.data() + 2)) return false;
    size_t off = 0;
    while (off < frame.size()) {
        ssize_t n = send(s, reinterpret_cast<const char*>(frame.data()) + off, frame.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

int SecureStream::fill(SOCKET s) {
    char tmp[1024];
    int n = static_cast<int>(recv(s, tmp, sizeof(tmp), 0));
    if (n > 0) in_.append(tmp, static_cast<size_t>(n));
    return n;
}

SecureStream::Result SecureStream::next(std::string& msg) {
    if (in_.size() < 2) return kNone;
    size_t len = (static_cast<uint8_t>(in_[0]) << 8) | static_cast<uint8_t>(in_[1]);
    if (len < kTagBytes || len > 8200) return kBad;
    if (in_.size() < 2 + len) return kNone;

    uint8_t nonce[kNonceBytes];
    streamNonce(!server_, recvCounter_, nonce);
    std::string plain(len - kTagBytes, '\0');
    bool ok = aead_.open(nonce, reinterpret_cast<const uint8_t*>(in_.data()), 2,
                         reinterpret_cast<const uint8_t*>(in_.data()) + 2, len,
                         plain.empty() ? nullptr : reinterpret_cast<uint8_t*>(&plain[0]));
    if (!ok) return kBad;
    ++recvCounter_;
    in_.erase(0, 2 + len);
    msg = std::move(plain);
    return kMessage;
}

}  // namespace tvccrypto
