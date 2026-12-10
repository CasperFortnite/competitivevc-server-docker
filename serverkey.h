#pragma once
// Competitive VC - the identity of a server ("server fingerprint pinning").
//
// Every server has a permanent key pair (made the first time it starts and kept in its data folder). When you join, the server
// proves it owns that key by signing the handshake. The first time, your client remembers the server's fingerprint; on later
// joins it must be the same, or you are warned (someone may be in between you and the server, or the server was reinstalled).

#include "crypto.h"

#include <cctype>
#include <string>

namespace serverkey {

// What the server signs: both temporary handshake keys, so the proof only works for this one connection.
inline tvccrypto::Bytes proofDigest(const tvccrypto::Bytes& clientPub, const tvccrypto::Bytes& serverPub) {
    const char tag[] = "CVC-SRV1";
    tvccrypto::Bytes in(tag, tag + sizeof(tag) - 1);
    in.insert(in.end(), clientPub.begin(), clientPub.end());
    in.insert(in.end(), serverPub.begin(), serverPub.end());
    return tvccrypto::sha256(in.data(), in.size());
}

// The full fingerprint (64 hex characters): SHA-256 of the server's public key. This is what a client saves.
inline std::string hashHex(const tvccrypto::Bytes& publicKey64) {
    tvccrypto::Bytes d = tvccrypto::sha256(publicKey64.data(), publicKey64.size());
    return tvccrypto::toHex(d.data(), d.size());
}

// The short form people compare: the first 96 bits as capitals in groups of four ("7F3A-91C4-E25B-8D06-1A2B-3C4D").
inline std::string text(const std::string& hash) {
    std::string out;
    for (size_t i = 0; i < hash.size() && i < 24; ++i) {
        if (i && i % 4 == 0) out += '-';
        out += static_cast<char>(std::toupper(static_cast<unsigned char>(hash[i])));
    }
    return out;
}

}  // namespace serverkey
