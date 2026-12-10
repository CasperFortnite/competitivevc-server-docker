#pragma once
// Competitive VC - shared network protocol (used by server.cpp and the client)
//
// Two connections to the same port number:
//   TCP (control): joining, the list of users, admin commands. Encrypted messages.
//   UDP (audio)  : PacketHeader + (for audio) one Opus frame.
//
// There are no accounts. Every user has an identity key (P-256) on their own PC; servers know users by the
// id of that key. The server password is mandatory; a second, admin password lets a user become admin.
//
// TCP starts in plain text with a key exchange, then every message is one encrypted frame (see crypto.h):
//   client -> server   HELLO2 <128 hex = client temporary public key>
//   server -> client   KEY <128 hex = server temporary public key>
// TCP, client -> server (encrypted from here on):
//   JOIN2 <128 hex identity public key> <128 hex signature> <name hex> <password hex> <client version, like 1.2.0>
//                                 (the server answers "ERR UPDATE_REQUIRED" if the client is older than the server)
//                                 signature = ECDSA over SHA-256("CVC-JOIN1" + client temporary key + server temporary
//                                 key), so it only works for this one connection. Server answers
//                                 OK <16 hex = session key> <your id> <64 hex = audio key> <your name>
//   PING                          (after JOIN) keeps the connection alive
//   RTT <ms>                      (after JOIN) my measured ping, so everybody can see it
//   ST <0-3>                      my own state: bit 0 = mic muted, bit 1 = deafened (shown to others as a badge)
//   INFO <client version>|<sound system and buffers>|<voice quality 0-2>   (shown to the server owner; sent every 15 s; no addresses)
//   PIC <hex of a small JPEG/PNG, max 3600 bytes>   set my profile picture ("PIC" alone removes it)
//   GETPIC <hash>                 ask for a picture I saw in a P line (answered with an I line)
//   Admin only (answered with "ERR NOT_ALLOWED" otherwise; admins cannot act on other admins):
//   KICK <id>   BAN <id> (bans the identity key and the IP address)   FMUTE <id> <0|1> (mute for everyone)   LOCK <0|1> (nobody new can join)
//   SGET (asks for the server settings)   MAXU <n> (max users, 1-32)   JPW <hex> (new join password, UTF-8 as hex)   SUPD (check for a server update)
// TCP, server -> client:
//   ERR <message>                ("ERR WRONG_PASSWORD" = the server password was wrong, "ERR NOT_ALLOWED",
//                                 "ERR ADMIN_GRANTED" = the password in JOIN2 was the admin password: the server now
//                                 remembers this identity as an admin and closes the connection; join again with the normal password)
//   P<TAB>id<TAB>name<TAB>userId<TAB>pictureHash[<TAB>pingMs[<TAB>flags]]   (a user is here / changed;
//                                 flags: bit 0 = admin, bit 1 = muted by an admin, bit 2 = mic muted, bit 3 = deafened, bit 4 = caster)
//   L<TAB>id<TAB>pingMs                                 (that user's ping to the server changed)
//   Q<TAB>id                                            (a user left)
//   S<TAB>0|1                                           (the server is locked / open)
//   V<TAB>maxUsers<TAB>canUpdate 0|1<TAB>serverVersion<TAB>tournamentMode 0|1<TAB>videoAllowed 0|1  (answer to SGET, admins only)
//   FEED 1|0 (client -> server)                         (a caster asks for the clean feeds of the players; ignored for non-casters)
//   CASTER <id> 1|0 (admin -> server)                   (give / take the caster role; the user's P line then shows flag bit 4)
//   VP<TAB>0|1                                          (video is allowed / switched off by an admin; sent on join only when off)
//   O<TAB>text                                          (a short "done" message for an admin)
//   I<TAB>hash<TAB>hex                                  (a profile picture)
// Video (optional camera): UDP packets of type kVideo, encrypted like audio. A client only receives video after
// it sent "VID 1" on the control connection ("VID 0" = stop). Each packet carries one piece of a H.264 frame:
//   [frame id u16][piece index u8][piece count u8][flags u8: bit 0 = key frame, bit 1 = screen share (otherwise camera)] + data

#include <cstdint>

// Audio format
constexpr int kSampleRate   = 48000;
constexpr int kChannels     = 1;
constexpr int kFrameSize    = 960;   // samples per frame = 20 ms at 48 kHz
constexpr int kMaxOpusBytes = 800;   // max encoded bytes per frame (room for the highest voice quality step, 256 kbit/s)

// Network
constexpr uint16_t kDefaultPort = 40000;
constexpr uint32_t kMagic = 0x32435654;   // "TVC2": old clients are ignored


enum PacketType : uint8_t {
    kHello = 1,   // client -> server: "I'm here" (also keeps the NAT hole open)
    kAudio = 2,   // one Opus frame
    kBye   = 3,   // client -> server: "I'm leaving"
    kPing  = 4,   // client -> server: 4-byte timestamp; the server sends it straight back as kPong
    kPong  = 5,
    kVideo = 6    // one piece of a camera or screen frame (see the video notes at the top)
};

// Clean feeds (tournaments): a player can mark a video packet by setting these bits in the header's seq field.
// The server then also forwards it to casters that asked for feeds ("FEED 1"), and with kVideoCastersOnly to nobody else.
constexpr uint16_t kVideoFeed = 1;          // also send this video to the casters
constexpr uint16_t kVideoCastersOnly = 2;   // only the casters get it (other players do not see this person's camera/screen)

#pragma pack(push, 1)
struct PacketHeader {
    uint32_t magic;
    uint8_t  type;
    uint8_t  reserved;
    uint16_t seq;        // increments by 1 per audio frame (wraps at 65535)
    uint32_t senderId;   // filled in by the SERVER so clients can't spoof it
    uint64_t token;      // session key from the login; the server zeroes it before forwarding
};
#pragma pack(pop)

static_assert(sizeof(PacketHeader) == 20, "PacketHeader must be 20 bytes");

constexpr int kHeaderSize    = sizeof(PacketHeader);
// Audio packets are encrypted (AES-256-GCM): header (20) + counter (8) + Opus data + tag (16)
constexpr int kAudioCounterBytes = 8;
constexpr int kAudioTagBytes     = 16;
constexpr int kVideoHeaderBytes = 5;     // frame id (2), piece index, piece count, flags
constexpr int kMaxVideoChunk    = 1100;  // video data per packet (keeps packets under the usual 1500-byte limit)
constexpr int kMaxPacketSize = kHeaderSize + kAudioCounterBytes + kVideoHeaderBytes + kMaxVideoChunk + kAudioTagBytes + 16;
