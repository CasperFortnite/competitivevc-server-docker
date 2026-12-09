#pragma once
// Competitive VC - encryption helpers (Windows' own CNG: nothing extra to install).
//
//  * Ecdh   : key agreement (P-256). Client and server each make a key pair, swap the public halves
//             and both end up with the same secret, without the secret ever being sent.
//  * Aead   : AES-256-GCM. Encrypts and also detects any change to the data.
//  * SecureStream : the TCP control connection after the key agreement: every message is one
//             encrypted frame.
//
// This protects against people listening in on the network (Wi-Fi, ISP, ...). It does not protect
// against someone actively sitting in between who swaps the keys (a man-in-the-middle attack).

#include "netcompat.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace tvccrypto {

using Bytes = std::vector<uint8_t>;

bool randomBytes(uint8_t* out, size_t n);
std::string toHex(const uint8_t* p, size_t n);
bool fromHex(const std::string& hex, Bytes& out);

constexpr size_t kKeyBytes = 32;
constexpr size_t kTagBytes = 16;
constexpr size_t kNonceBytes = 12;

class Aead {
public:
    Aead();
    ~Aead();
    Aead(const Aead&) = delete;
    Aead& operator=(const Aead&) = delete;
    bool setKey(const uint8_t key[kKeyBytes]);
    bool ready() const;
    // out must have room for n + 16 bytes (the encrypted data followed by the tag)
    bool seal(const uint8_t nonce[kNonceBytes], const uint8_t* aad, size_t aadLen,
              const uint8_t* plain, size_t n, uint8_t* out);
    // in = encrypted data followed by the 16-byte tag; out needs inLen - 16 bytes. False if it was changed.
    bool open(const uint8_t nonce[kNonceBytes], const uint8_t* aad, size_t aadLen,
              const uint8_t* in, size_t inLen, uint8_t* out);
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};

class Ecdh {
public:
    Ecdh();
    ~Ecdh();
    Ecdh(const Ecdh&) = delete;
    Ecdh& operator=(const Ecdh&) = delete;
    bool generate();
    Bytes publicKey() const;                                  // 64 bytes
    bool derive(const Bytes& peerPublic, uint8_t key[kKeyBytes]);   // false if the peer key is invalid
    // A second possible key for the same agreement, with the shared secret taken in the other byte order.
    // Only the Linux build fills it (Windows' CNG and OpenSSL could disagree on the order, so the Linux server
    // tries both when the first message arrives). Returns false when there is no alternative.
    bool deriveAlt(const Bytes& peerPublic, uint8_t key[kKeyBytes]);
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};

// SHA-256 of some bytes (32 bytes).
Bytes sha256(const uint8_t* p, size_t n);

// A user's identity: a long-lived P-256 signing key kept on their PC. The public half identifies
// them to servers (no account, no login service); the private half signs the join handshake.
class Identity {
public:
    Identity();
    ~Identity();
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;
    bool generate();
    bool load(const Bytes& privateBlob);        // what exportPrivate() returned (96 bytes)
    Bytes exportPrivate() const;                // X, Y, d - 32 bytes each. Keep secret!
    Bytes publicKey() const;                    // 64 bytes (X then Y)
    bool sign(const Bytes& hash32, Bytes& sig64) const;
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};

// Checks a signature made by Identity::sign.
bool verifySignature(const Bytes& publicKey64, const Bytes& hash32, const Bytes& sig64);

// The short stable id of an identity (hex of the first 16 bytes of SHA-256 of the public key).
std::string identityId(const Bytes& publicKey64);

// Nonce for audio packets: 4 bytes sender id + 8 bytes counter (never repeats for one sender).
void audioNonce(uint32_t senderId, uint64_t counter, uint8_t nonce[kNonceBytes]);

class SecureStream {
public:
    explicit SecureStream(bool isServer);   // who is using this end (the two directions use different nonces)
    bool setKey(const uint8_t key[kKeyBytes]);

    // Encrypts one message and sends it as one frame. Thread-safe.
    bool sendMessage(SOCKET s, const std::string& msg);

    // Reads whatever is available on the socket into the buffer. Returns recv()'s result.
    int fill(SOCKET s);

    enum Result { kNone, kMessage, kBad };
    // Takes one complete message out of the buffer (kNone = need more data, kBad = broken or forged).
    Result next(std::string& msg);

private:
    Aead aead_;
    bool server_;
    std::mutex sendMtx_;
    uint64_t sendCounter_ = 0;
    uint64_t recvCounter_ = 0;
    std::string in_;
};

}  // namespace tvccrypto
