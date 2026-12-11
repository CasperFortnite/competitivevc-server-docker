// Competitive VC - relay server engine. See server_core.h.

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#endif
#include "netcompat.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#ifndef _WIN32
#include <csignal>
#endif

#include "crypto.h"
#include "textutil.h"
#include "protocol.h"
#include "server_core.h"
#include "serverkey.h"
#include "version.h"

#ifdef _WIN32
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#endif

using Clock = std::chrono::steady_clock;

namespace {

constexpr int kMaxConnections = 64;
constexpr int kMaxFailures = 5;   // wrong passwords from one address before it is locked out for 10 minutes

// ---- limits against flooding (all generous: normal use never gets near them) ----
constexpr int kMaxConnectionsPerIp = 8;      // open connections from one address (friends in one house, plus a quick reconnect)
constexpr double kJoinBurst = 30, kJoinPerSecond = 1.0;   // connection attempts from one address: 30 at once, then 1 per second
constexpr int kHandshakeSeconds = 15;        // from connecting to a finished join (stops slow, never-ending handshakes)
constexpr double kAudioPerSecond = 250, kAudioBurst = 500;   // audio packets per user (normal: 50-100 per second)
constexpr double kTourneyVideoBytesPerSecond = 5e6, kTourneyVideoBurst = 8e6;   // tournament mode: about 40 Mbit/s per player (a high quality screen share and a camera together)
constexpr double kVideoBytesPerSecond = 2.5e6, kVideoBurst = 4e6;   // video bytes per user (about 20 Mbit/s; a 1080p60 share is 6)
constexpr double kMiscPerSecond = 20, kMiscBurst = 40;       // pings, hellos and other small packets per user
constexpr double kCtlPerSecond = 10, kCtlBurst = 60;         // control messages per user (normal: about 1 per second)
constexpr double kCtlPicCost = 10;                           // a profile picture goes to everybody, so it counts as 10
constexpr double kCtlKickDebt = 60;                          // someone who keeps flooding anyway is disconnected

// A token bucket: 'cap' at most at once, refilled at 'rate' per second. take() says whether there was enough left.
struct Bucket {
    double tokens = 0, cap = 0, rate = 0;
    Clock::time_point last{};
    void setup(double capacity, double perSecond) { cap = capacity; rate = perSecond; tokens = capacity; last = Clock::now(); }
    bool take(double cost, Clock::time_point now) {
        double dt = std::chrono::duration<double>(now - last).count();
        last = now;
        if (dt > 0) { tokens += dt * rate; if (tokens > cap) tokens = cap; }
        if (tokens >= cost) { tokens -= cost; return true; }
        tokens -= 1;   // asking too much keeps costing: a steady flood runs the bucket far below zero
        return false;
    }
};

uint64_t randomToken() {
    uint64_t t = 0;
    do {
        tvccrypto::randomBytes(reinterpret_cast<uint8_t*>(&t), sizeof(t));
    } while (t == 0);
    return t;
}

bool sendAll(SOCKET s, const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        int n = send(s, data.data() + off, static_cast<int>(data.size() - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}
bool sendLine(SOCKET s, const std::string& line) { return sendAll(s, line + "\n"); }

bool readLine(SOCKET s, std::string& buf, std::string& line, Clock::time_point deadline) {
    for (;;) {
        size_t nl = buf.find('\n');
        if (nl != std::string::npos) {
            line = buf.substr(0, nl);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            buf.erase(0, nl + 1);
            return true;
        }
        if (buf.size() > 4096) return false;
        if (Clock::now() > deadline) return false;
        char tmp[512];
        int n = recv(s, tmp, sizeof(tmp), 0);
        if (n <= 0) return false;   // closed, timed out, or error
        buf.append(tmp, static_cast<size_t>(n));
    }
}

struct Client {
    uint32_t id = 0;
    uint64_t token = 0;      // session key used in UDP packets
    std::string name;
    std::string userId;   // the user's identity id (what clients key volume/mute on)
    std::string avatar;      // hash of the profile picture ("" = none)
    std::string pic;         // the picture itself (a small JPEG/PNG)
    bool admin = false;
    int selfState = 0;       // what the user did themselves: bit 0 = mic muted, bit 1 = deafened (shown as a badge)
    bool forceMuted = false; // an admin muted this user for everybody: their audio is not forwarded
    SOCKET tcp = INVALID_SOCKET;
    int ping = -1;           // round trip reported by the client, ms (-1 = unknown)
    std::string info;        // "version|audio system|voice quality" reported by the client (display only)
    in_addr ip{};            // address the join came from; UDP must come from the same one
    sockaddr_in udp{};
    bool hasUdp = false;
    bool wantsVideo = false;   // sent "VID 1": forward camera video to this client
    bool caster = false;       // a caster (marked by an admin; later also by a paid licence): may receive clean feeds
    bool wantsFeed = false;    // a caster that asked for clean feeds ("FEED 1" = all players, "FEEDSET <ids>" = only those players)
    int selfShare = 0;         // guarded by mtx: this client says it is sharing its camera (bit 0) / screen (bit 1)
    bool feedAll = false;      // guarded by mtx: "FEED 1" (all players) instead of a list
    std::set<uint32_t> feedFrom;   // guarded by mtx: the players whose clean feed this caster gets ("FEEDSET")
    Clock::time_point lastKeyReq{};   // guarded by mtx: when this client was last asked for a key frame (so nobody can make it flood)
    Clock::time_point joined = Clock::now();
    std::shared_ptr<tvccrypto::SecureStream> chan;   // the encrypted control connection
    Bucket audioB, videoB, miscB, ctlB;              // flood limits (see the constants at the top)
    Clock::time_point lastThrottleLog{};

    Client() {
        audioB.setup(kAudioBurst, kAudioPerSecond);
        videoB.setup(kVideoBurst, kVideoBytesPerSecond);
        miscB.setup(kMiscBurst, kMiscPerSecond);
        ctlB.setup(kCtlBurst, kCtlPerSecond);
    }

    bool send(const std::string& line) { return chan && chan->sendMessage(tcp, line); }
};

std::string presenceLine(const Client& c) {
    int flags = (c.admin ? 1 : 0) | (c.caster ? 16 : 0) | (c.forceMuted ? 2 : 0) | ((c.selfState & 1) ? 4 : 0) | ((c.selfState & 2) ? 8 : 0) | (c.selfShare ? 32 : 0);
    return "P\t" + std::to_string(c.id) + "\t" + c.name + "\t" + c.userId + "\t" + c.avatar + "\t" + std::to_string(c.ping) +
           "\t" + std::to_string(flags);
}

bool sameSecret(const std::string& a, const std::string& b) {
    unsigned diff = a.size() == b.size() ? 0 : 1;
    for (size_t i = 0; i < a.size() && i < b.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

// "1.2.3" < "1.10.0": compares the numbers part by part
bool versionLess(const std::string& a, const std::string& b) {
    auto next = [](const std::string& s, size_t& pos) -> long {
        long v = 0;
        while (pos < s.size() && s[pos] != '.') { if (s[pos] >= '0' && s[pos] <= '9') v = v * 10 + (s[pos] - '0'); ++pos; }
        if (pos < s.size()) ++pos;
        return v;
    };
    size_t pa = 0, pb = 0;
    for (int i = 0; i < 4; ++i) {
        long x = next(a, pa), y = next(b, pb);
        if (x != y) return x < y;
    }
    return false;
}

// Addresses are never shown, logged or saved as text: a ban keeps only a salted hash of the address
// (the salt is secret and stays in the server settings), enough to recognise the same address again.
tvccrypto::Bytes g_ipSalt;
std::string ipText(in_addr a) {
    tvccrypto::Bytes in = g_ipSalt;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&a);
    in.insert(in.end(), p, p + 4);
    tvccrypto::Bytes h = tvccrypto::sha256(in.data(), in.size());
    return h.size() == 32 ? tvccrypto::toHex(h.data(), 12) : std::string();
}

std::string fromHexString(const std::string& hex, size_t maxBytes) {
    tvccrypto::Bytes b;
    if (hex.size() > maxBytes * 2 || !tvccrypto::fromHex(hex, b)) return std::string();
    return std::string(b.begin(), b.end());
}

constexpr int kMaxPicBytes = 3600;   // a 64x64 JPEG is about 2-3 kB; the hex form must fit one control message

// A JPEG or PNG (checked by its first bytes); an empty string is allowed too (= no picture)
// The name of the server: no control characters or tabs, at most 40 bytes (not cut in the middle of a character). Empty = no name.
std::string cleanServerName(const std::string& in) {
    std::string s;
    for (unsigned char ch : in) {
        if (ch < 0x20 || ch == 0x7F) continue;
        s += static_cast<char>(ch);
    }
    size_t a = s.find_first_not_of(' '), b = s.find_last_not_of(' ');
    s = a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
    if (s.size() > 40) {
        size_t cut = 40;
        while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
        s.resize(cut);
    }
    return s;
}

bool pictureBytesOk(const std::string& data) {
    if (data.empty()) return true;
    return data.size() >= 4 && ((static_cast<uint8_t>(data[0]) == 0xFF && static_cast<uint8_t>(data[1]) == 0xD8) ||
                                (static_cast<uint8_t>(data[0]) == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G'));
}

}  // namespace

// ---------------------------------------------------------------------------
// Everything a running server needs. Connection threads hold a shared_ptr to it,
// so it stays alive until the last of them has finished, even after stop().
// ---------------------------------------------------------------------------
struct RelayServer::Impl : std::enable_shared_from_this<RelayServer::Impl> {
    std::atomic<bool> running{false};
    tvccrypto::Identity serverId;      // the permanent identity of this server (signs every handshake)
    tvccrypto::Bytes serverIdPub;
    uint16_t port = 0;
    bool echo = false;
    SOCKET udp = INVALID_SOCKET;
    SOCKET listener = INVALID_SOCKET;
    std::thread udpThread, tcpThread;
    std::atomic<int> connections{0};

    std::mutex mtx;   // guards clients and nextId
    std::map<uint64_t, std::shared_ptr<Client>> clients;   // by session key
    uint32_t nextId = 1;

    std::function<void(const std::string&)> log;
    std::function<void()> changed;
    std::string password;       // guarded by mtx; the join password (mandatory)
    std::string adminPassword;  // guarded by mtx; empty = nobody can become admin
    std::map<std::string, std::string> adminKeys;   // identity id -> name, guarded by mtx
    std::map<std::string, std::string> casterKeys;  // identity id -> name of the casters, guarded by mtx
    std::map<std::string, std::string> bannedKeys;  // identity id -> name, guarded by mtx
    std::map<std::string, std::string> bannedIps;   // identity id -> IP address it was banned from, guarded by mtx
    bool locked = false;        // guarded by mtx
    int maxUsers = RelayServer::kDefaultMaxUsers;   // guarded by mtx
    bool allowVideo = true;     // guarded by mtx; false = video packets are dropped
    std::string icon;           // guarded by mtx; the server icon (a small JPEG/PNG), empty = none
    std::string serverName;     // guarded by mtx; the name every client shows for this server, empty = none
    std::string minClientVersion;   // guarded by mtx; clients older than this are refused
    std::function<void()> listsChanged;   // guarded by mtx (copied before calling)
    std::function<void()> settingsChanged;   // guarded by mtx (copied before calling)
    std::function<void()> updateHandler;     // guarded by mtx (copied before calling); empty = cannot update from here
    bool tournament = false;                 // guarded by mtx: tournament mode, no updates
    // Wrong-password tracking per IP address (guarded by mtx)
    struct Fail { int count = 0; Clock::time_point until{}; };
    std::map<uint32_t, Fail> fails;
    // Connection limits per address (guarded by mtx)
    struct IpState { int open = 0; Bucket joins; };
    std::map<uint32_t, IpState> ipStates;
    Clock::time_point lastLimitLog{};

    // One key for all audio packets of this server run, handed to each player over the encrypted control
    // connection. The server never decrypts audio itself: it only forwards the packets.
    uint8_t groupKey[tvccrypto::kKeyBytes] = {};

    void say(const std::string& s) { if (log) log(s); }
    // Something an admin did: logged with the admin's short identity id (names can be copied, ids cannot), and also handed to
    // the audit logger (the host keeps those lines in a file that stays after a restart).
    std::function<void(const std::string&)> auditLog;
    void sayAdmin(const Client& admin, const std::string& s) {
        std::string t = s + " [admin id " + admin.userId.substr(0, 8) + "]";
        say(t);
        if (auditLog) auditLog(t);
    }
    void notify() { if (changed) changed(); }

    // mtx must be held
    void broadcast(const std::string& line, uint64_t exceptToken) {
        for (auto& kv : clients) {
            if (kv.first == exceptToken) continue;
            kv.second->send(line);
        }
    }

    void fireListsChanged() {
        std::function<void()> f;
        { std::lock_guard<std::mutex> lock(mtx); f = listsChanged; }
        if (f) f();
    }

    void fireSettingsChanged() {
        std::function<void()> f;
        { std::lock_guard<std::mutex> lock(mtx); f = settingsChanged; }
        if (f) f();
    }

    // Tournament mode on or off (mtx must be held). On: normal video stops (only the clean feeds for the casters are allowed).
    // Off: the feeds stop. Everybody is told.
    void applyVideoLimit(Client& c) {   // (mtx must be held)
        if (tournament) c.videoB.setup(kTourneyVideoBurst, kTourneyVideoBytesPerSecond);
        else c.videoB.setup(kVideoBurst, kVideoBytesPerSecond);
    }

    void applyTournamentLocked(bool on) {
        tournament = on;
        for (auto& kv : clients) applyVideoLimit(*kv.second);
        broadcast(std::string("TN\t") + (on ? "1" : "0"), 0);
        for (auto& kv : clients) {
            if (on) kv.second->wantsVideo = false;
            else kv.second->wantsFeed = false;
        }
    }

    // Tells one admin the settings they can change (never the join password)
    void sendSettings(const std::shared_ptr<Client>& c) {
        int mu;
        bool canUpdate, tour, vid;
        { std::lock_guard<std::mutex> lock(mtx); mu = maxUsers; canUpdate = static_cast<bool>(updateHandler); tour = tournament; vid = allowVideo; }
        c->send("V\t" + std::to_string(mu) + "\t" + (canUpdate ? "1" : "0") + "\t" + TVC_VERSION + "\t" + (tour ? "1" : "0") + "\t" + (vid ? "1" : "0"));
    }

    // Finds a connected user by id; mtx must be held
    std::shared_ptr<Client> findById(uint32_t id) {
        for (auto& kv : clients) if (kv.second->id == id) return kv.second;
        return nullptr;
    }

    // Commands a connected user can send after joining (admin ones are checked here, not trusted from the client)
    void handleCommand(const std::shared_ptr<Client>& c, const std::string& line, uint32_t ipKey) {
        if (line.rfind("SHARE ", 0) == 0) {   // "I am sharing my camera / screen": casters can see who has something to show
            int v = std::atoi(line.c_str() + 6) & 3;
            std::lock_guard<std::mutex> lock(mtx);
            if (!clients.count(c->token) || c->selfShare == v) return;
            c->selfShare = v;
            broadcast(presenceLine(*c), 0);
            return;
        }
        if (line.rfind("ST ", 0) == 0) {
            int st = std::atoi(line.c_str() + 3) & 3;
            std::lock_guard<std::mutex> lock(mtx);
            if (!clients.count(c->token) || c->selfState == st) return;
            c->selfState = st;
            broadcast(presenceLine(*c), 0);
            return;
        }
        if (line.rfind("INFO ", 0) == 0) {
            std::string v = line.substr(5, 200);
            for (char& ch : v) if (static_cast<unsigned char>(ch) < 32 || static_cast<unsigned char>(ch) > 126) ch = '?';
            std::lock_guard<std::mutex> lock(mtx);
            c->info = v;
            return;
        }
        if (line.rfind("PIC", 0) == 0 && (line.size() == 3 || line[3] == ' ')) {
            std::string data = line.size() > 4 ? fromHexString(line.substr(4), kMaxPicBytes) : std::string();
            bool valid = data.empty() ||
                         (data.size() >= 4 && ((static_cast<uint8_t>(data[0]) == 0xFF && static_cast<uint8_t>(data[1]) == 0xD8) ||
                                              (static_cast<uint8_t>(data[0]) == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G')));
            if (!valid) { c->send("ERR That picture is not valid or too big."); return; }
            std::string hash;
            if (!data.empty()) {
                tvccrypto::Bytes d = tvccrypto::sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
                if (d.size() == 32) hash = tvccrypto::toHex(d.data(), 8);
            }
            std::lock_guard<std::mutex> lock(mtx);
            if (!clients.count(c->token)) return;
            c->pic = data;
            c->avatar = hash;
            broadcast(presenceLine(*c), 0);
            return;
        }
        if (line.rfind("GETPIC ", 0) == 0) {
            std::string hash = line.substr(7);
            std::string data;
            {
                std::lock_guard<std::mutex> lock(mtx);
                for (auto& kv : clients)
                    if (!hash.empty() && kv.second->avatar == hash) { data = kv.second->pic; break; }
            }
            if (!data.empty() && hash.size() <= 32 && dh::onlySafeChars(hash))
                c->send("I\t" + hash + "\t" + tvccrypto::toHex(reinterpret_cast<const uint8_t*>(data.data()), data.size()));
            return;
        }

        // Everything below is for admins only
        bool isCmd = line.rfind("KICK ", 0) == 0 || line.rfind("BAN ", 0) == 0 || line.rfind("FMUTE ", 0) == 0 || line.rfind("LOCK ", 0) == 0 ||
                     line.rfind("MAXU ", 0) == 0 || line.rfind("JPW ", 0) == 0 || line == "SGET" || line == "SUPD" ||
                     line == "ICON" || line.rfind("ICON ", 0) == 0 || line == "SNAME" || line.rfind("SNAME ", 0) == 0 || line.rfind("TOURN ", 0) == 0 || line.rfind("VIDEO ", 0) == 0 || line.rfind("CASTER ", 0) == 0;
        if (!isCmd) return;
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (!c->admin || !adminKeys.count(c->userId)) {   // also false once the owner revoked it
                c->admin = false;
                c->send("ERR NOT_ALLOWED");
                return;
            }
        }
        if (line == "SGET") { sendSettings(c); return; }
        if (line == "SUPD") {
            std::function<void()> h;
            bool tour;
            { std::lock_guard<std::mutex> lock(mtx); h = updateHandler; tour = tournament; }
            if (tour) { c->send("ERR Tournament mode is on: the server does not update. Turn tournament mode off on the server first."); return; }
            if (!h) { c->send("ERR This server cannot be updated from here (it updates itself in another way)."); return; }
            sayAdmin(*c, c->name + " asked the server to check for a new version");
            h();
            c->send("O\tThe server is checking for a new version. If there is one, it installs it and restarts: everyone reconnects in a moment.");
            return;
        }
        if (line == "ICON" || line.rfind("ICON ", 0) == 0) {   // the server icon: "ICON <hex of the picture>", or "ICON" to remove it
            std::string data = line.size() > 5 ? fromHexString(line.substr(5), kMaxPicBytes) : std::string();
            if ((line.size() > 5 && data.empty()) || !pictureBytesOk(data)) { c->send("ERR That picture is not valid or too big."); return; }
            {
                std::lock_guard<std::mutex> lock(mtx);
                icon = data;
                broadcast("SI\t" + tvccrypto::toHex(reinterpret_cast<const uint8_t*>(data.data()), data.size()), 0);
            }
            sayAdmin(*c, c->name + (data.empty() ? " removed the server icon" : " changed the server icon"));
            fireSettingsChanged();
            c->send(std::string("O\t") + (data.empty() ? "The server icon was removed." : "The server icon was changed."));
            return;
        }
        if (line == "SNAME" || line.rfind("SNAME ", 0) == 0) {   // the server name: "SNAME <name>", or "SNAME" to remove it
            std::string nm = cleanServerName(line.size() > 6 ? line.substr(6) : std::string());
            {
                std::lock_guard<std::mutex> lock(mtx);
                serverName = nm;
                broadcast("SN\t" + nm, 0);
            }
            sayAdmin(*c, c->name + (nm.empty() ? " removed the server name" : " changed the server name to " + nm));
            fireSettingsChanged();
            c->send(std::string("O\t") + (nm.empty() ? "The server name was removed." : "The server name was changed."));
            return;
        }
        if (line.rfind("TOURN ", 0) == 0) {   // tournament mode: no normal video, only the clean feeds for the casters; the server does not update
            bool on = line.substr(6) == "1";
            {
                std::lock_guard<std::mutex> lock(mtx);
                applyTournamentLocked(on);
            }
            sayAdmin(*c, c->name + (on ? " switched tournament mode on" : " switched tournament mode off"));
            fireSettingsChanged();
            sendSettings(c);
            c->send(std::string("O\t") + (on ? "Tournament mode is on: no normal video, only the feeds for the casters. The server does not update."
                                              : "Tournament mode is off."));
            notify();
            return;
        }
        if (line.rfind("VIDEO ", 0) == 0) {   // allow / forbid video for everybody
            bool on = line.substr(6) == "1";
            {
                std::lock_guard<std::mutex> lock(mtx);
                allowVideo = on;
                broadcast(std::string("VP\t") + (on ? "1" : "0"), 0);
                if (!on) for (auto& kv : clients) kv.second->wantsVideo = false;
            }
            sayAdmin(*c, c->name + (on ? " allowed video" : " switched video off"));
            fireSettingsChanged();
            sendSettings(c);
            c->send(std::string("O\t") + (on ? "Video is allowed on this server." : "Video is switched off: cameras and screen sharing stop and cannot be started."));
            notify();
            return;
        }
        if (line.rfind("MAXU ", 0) == 0) {
            int n = std::atoi(line.c_str() + 5);
            if (n < 1 || n > RelayServer::kHardMaxUsers) {
                c->send("ERR The maximum number of users must be between 1 and " + std::to_string(RelayServer::kHardMaxUsers) + ".");
                return;
            }
            { std::lock_guard<std::mutex> lock(mtx); maxUsers = n; }
            sayAdmin(*c, c->name + " set the maximum number of users to " + std::to_string(n));
            fireSettingsChanged();
            sendSettings(c);
            c->send("O\tMaximum number of users: " + std::to_string(n) + ". People who are already connected stay.");
            notify();
            return;
        }
        if (line.rfind("JPW ", 0) == 0) {
            std::string pw = fromHexString(line.substr(4), 128);
            bool printable = true;
            for (unsigned char ch : pw) if (ch < 32 || ch == 127) printable = false;
            std::string adminPw;
            { std::lock_guard<std::mutex> lock(mtx); adminPw = adminPassword; }
            if (!printable || pw.size() < kMinNewPasswordLength) {
                c->send("ERR The join password needs at least " + std::to_string(kMinNewPasswordLength) + " characters.");
                return;
            }
            if (!adminPw.empty() && sameSecret(adminPw, pw)) {
                c->send("ERR The join password cannot be the same as the admin password.");
                return;
            }
            { std::lock_guard<std::mutex> lock(mtx); password = pw; }
            sayAdmin(*c, c->name + " changed the join password");
            fireSettingsChanged();
            c->send("O\tThe join password was changed. It applies to the next person who joins: people who are connected stay.");
            return;
        }
        if (line.rfind("LOCK ", 0) == 0) {
            bool on = line.substr(5) == "1";
            { std::lock_guard<std::mutex> lock(mtx); locked = on; broadcast(std::string("S\t") + (on ? "1" : "0"), 0); }
            sayAdmin(*c, c->name + (on ? " locked the server" : " opened the server"));
            notify();
            return;
        }
        if (line.rfind("CASTER ", 0) == 0) {   // CASTER <user id> 0|1: give or take the caster role (anyone, admins too)
            unsigned long id = 0;
            int on = 0;
            if (std::sscanf(line.c_str() + 7, "%lu %d", &id, &on) != 2) return;
            std::string who;
            {
                std::lock_guard<std::mutex> lock(mtx);
                auto t = findById(static_cast<uint32_t>(id));
                if (!t) { c->send("ERR NOT_ALLOWED"); return; }
                t->caster = on != 0;
                if (on) casterKeys[t->userId] = t->name; else { casterKeys.erase(t->userId); t->wantsFeed = false; }
                who = t->name + " (id " + t->userId.substr(0, 8) + ")";
                broadcast(presenceLine(*t), 0);
            }
            sayAdmin(*c, c->name + (on ? " made " : " removed the caster role from ") + who + (on ? " a caster" : ""));
            fireListsChanged();
            c->send(std::string("O\t") + (on ? "That user is now a caster and can receive clean feeds." : "That user is no longer a caster."));
            notify();
            return;
        }
        size_t sp = line.find(' ');
        std::string rest = line.substr(sp + 1);
        uint32_t target = static_cast<uint32_t>(std::strtoul(rest.c_str(), nullptr, 10));
        std::string cmd = line.substr(0, sp);
        std::shared_ptr<Client> t;
        {
            std::lock_guard<std::mutex> lock(mtx);
            t = findById(target);
            if (!t || t->admin || t.get() == c.get()) { c->send("ERR NOT_ALLOWED"); return; }   // admins cannot act on admins (or themselves)
            if (cmd == "FMUTE") {
                size_t sp2 = rest.find(' ');
                t->forceMuted = sp2 != std::string::npos && rest.substr(sp2 + 1) == "1";
                broadcast(presenceLine(*t), 0);
            } else if (cmd == "BAN") {
                bannedKeys[t->userId] = t->name;
                bannedIps[t->userId] = ipText(t->ip);
                t->send("K\tban");   // tells the app not to reconnect by itself
                cvcShutdownBoth(t->tcp);
            } else if (cmd == "KICK") {
                t->send("K\tkick");
                cvcShutdownBoth(t->tcp);
            }
        }
        const std::string who = t->name + " (id " + t->userId.substr(0, 8) + ")";
        if (cmd == "FMUTE") sayAdmin(*c, c->name + (t->forceMuted ? " muted " : " unmuted ") + who + " for everyone");
        else if (cmd == "BAN") { sayAdmin(*c, c->name + " banned " + who); fireListsChanged(); }
        else sayAdmin(*c, c->name + " removed " + who);
        notify();
    }

    void handleConnection(SOCKET s) {
        struct Guard {
            Impl* self;
            SOCKET s;
            ~Guard() { cvcCloseSocket(s); --self->connections; }
        } guard{this, s};

        cvcSetTimeoutMs(s, SO_RCVTIMEO, 8000);
        cvcSetTimeoutMs(s, SO_SNDTIMEO, 3000);
        // The whole join must finish in a few seconds: someone sending one byte at a time cannot hold a connection open
        Clock::time_point deadline = Clock::now() + std::chrono::seconds(kHandshakeSeconds);

        sockaddr_in peer{};
        cvcSockLen peerLen = sizeof(peer);
        getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen);

        // 1. Key exchange in plain text (only public keys travel), 2. everything after is encrypted
        std::string buf, line;
        if (!readLine(s, buf, line, deadline)) return;
        tvccrypto::Bytes clientPub;
        const bool v3 = line.rfind("HELLO3 ", 0) == 0;   // a client that checks the identity of the server (HELLO2 = an older one)
        if ((!v3 && line.rfind("HELLO2 ", 0) != 0) || !tvccrypto::fromHex(line.substr(7), clientPub)) {
            sendLine(s, "ERR Please update Competitive VC (this server uses encryption).");
            return;
        }
        auto chan = std::make_shared<tvccrypto::SecureStream>(true);
        tvccrypto::Bytes serverPub;
        uint8_t altKey[tvccrypto::kKeyBytes];
        bool haveAltKey = false;   // see Ecdh::deriveAlt: the first message decides which of the two keys the client used
        {
            tvccrypto::Ecdh ecdh;
            uint8_t key[tvccrypto::kKeyBytes];
            if (!ecdh.generate() || !ecdh.derive(clientPub, key) || !chan->setKey(key)) {
                sendLine(s, "ERR Encryption setup failed.");
                return;
            }
            auto pub = ecdh.publicKey();
            if (pub.size() != 64) return;
            serverPub = pub;
            haveAltKey = ecdh.deriveAlt(clientPub, altKey);
            if (v3) {   // KEY3 <temporary key> <server identity public key> <signature over both temporary keys>
                tvccrypto::Bytes proof;
                if (!serverId.sign(serverkey::proofDigest(clientPub, pub), proof)) return;
                sendLine(s, "KEY3 " + tvccrypto::toHex(pub.data(), pub.size()) + " " +
                                tvccrypto::toHex(serverIdPub.data(), serverIdPub.size()) + " " + tvccrypto::toHex(proof.data(), proof.size()));
            } else {
                sendLine(s, "KEY " + tvccrypto::toHex(pub.data(), pub.size()));
            }
        }
        auto readMessage = [&](std::string& out) -> bool {
            for (;;) {
                auto r = chan->next(out);
                if (r == tvccrypto::SecureStream::kMessage) { haveAltKey = false; return true; }
                if (r == tvccrypto::SecureStream::kBad) {
                    if (haveAltKey) {   // the very first message did not open with the first key: try the other
                        haveAltKey = false;
                        if (!chan->setKey(altKey)) return false;
                        continue;
                    }
                    return false;
                }
                if (Clock::now() > deadline) return false;   // a join that takes too long
                if (chan->fill(s) <= 0) return false;   // closed, timed out or error
            }
        };
        auto reply = [&](const std::string& m) { chan->sendMessage(s, m); };

        if (!readMessage(line)) return;
        // JOIN2 <identity public key hex> <signature hex> <name hex> <password hex> <client version>
        std::string idPubHex, sigHex, nameHex, passHex, clientVersion;
        {
            std::vector<std::string> w;
            size_t st = 0;
            while (w.size() < 6) {
                size_t sp = line.find(' ', st);
                if (sp == std::string::npos) { w.push_back(line.substr(st)); break; }
                w.push_back(line.substr(st, sp - st));
                st = sp + 1;
            }
            if (w.size() != 6 || w[0] != "JOIN2") {
                reply("ERR UPDATE_REQUIRED");   // a version from before the version check existed
                return;
            }
            idPubHex = w[1]; sigHex = w[2]; nameHex = w[3]; passHex = w[4]; clientVersion = w[5];
            std::string minV;
            { std::lock_guard<std::mutex> lock(mtx); minV = minClientVersion; }
            if (!minV.empty() && versionLess(clientVersion, minV)) {
                say("Join refused: old version " + clientVersion.substr(0, 16));
                reply("ERR UPDATE_REQUIRED");
                return;
            }
        }
        const uint32_t ipKey = peer.sin_addr.s_addr;

        // A banned address is refused before anything else (a new key does not help)
        {
            std::string ipStr = ipText(peer.sin_addr);
            std::lock_guard<std::mutex> lock(mtx);
            for (auto& kv : bannedIps) {
                if (kv.second == ipStr) {
                    say("Join refused: banned address");
                    reply("ERR You are banned from this server.");
                    return;
                }
            }
        }

        // Too many wrong passwords from this address: refuse without even looking
        {
            std::lock_guard<std::mutex> lock(mtx);
            auto f = fails.find(ipKey);
            if (f != fails.end() && f->second.count >= kMaxFailures && Clock::now() < f->second.until) {
                auto mins = std::chrono::duration_cast<std::chrono::minutes>(f->second.until - Clock::now()).count() + 1;
                reply("ERR Too many wrong passwords. Try again in " + std::to_string(mins) + " minutes.");
                return;
            }
        }

        // Who is this? The user signs the handshake (both temporary keys) with their identity key.
        tvccrypto::Bytes idPub, sig;
        if (!tvccrypto::fromHex(idPubHex, idPub) || idPub.size() != 64 || !tvccrypto::fromHex(sigHex, sig) || sig.size() != 64) {
            reply("ERR Please update Competitive VC.");
            return;
        }
        {
            tvccrypto::Bytes msg;
            const char* tag = "CVC-JOIN1";
            msg.insert(msg.end(), tag, tag + std::strlen(tag));
            msg.insert(msg.end(), clientPub.begin(), clientPub.end());
            msg.insert(msg.end(), serverPub.begin(), serverPub.end());
            tvccrypto::Bytes digest = tvccrypto::sha256(msg.data(), msg.size());
            if (!tvccrypto::verifySignature(idPub, digest, sig)) {
                say("Join refused: bad identity signature");
                reply("ERR Your identity could not be verified.");
                return;
            }
        }
        std::string userId = tvccrypto::identityId(idPub);
        std::string givenPassword = fromHexString(passHex, 128);
        bool isAdminPw = false;

        {
            std::string wanted, adminPw;
            { std::lock_guard<std::mutex> lock(mtx); wanted = password; adminPw = adminPassword; }
            // The admin password typed in the password field: not a way in, but it makes this user an admin
            // (checked below, after the ban check); they then join again with the normal password.
            isAdminPw = !adminPw.empty() && !sameSecret(adminPw, wanted) && sameSecret(adminPw, givenPassword);
            if (wanted.empty()) {
                reply("ERR This server has no password set, so it cannot accept anyone yet.");
                return;
            }
            if (!isAdminPw && !sameSecret(wanted, givenPassword)) {
                {
                    std::lock_guard<std::mutex> lock(mtx);
                    if (fails.size() > 1000) {   // forget old lockouts so this list cannot grow without end
                        auto now = Clock::now();
                        for (auto it = fails.begin(); it != fails.end();) {
                            if (it->second.count < kMaxFailures || now >= it->second.until) it = fails.erase(it);
                            else ++it;
                        }
                    }
                    Fail& f = fails[ipKey];
                    if (++f.count >= kMaxFailures) f.until = Clock::now() + std::chrono::minutes(10);
                }
                say("Join refused: wrong or missing password");
                cvcSleepMs(1000);   // slows down anyone guessing
                reply("ERR WRONG_PASSWORD");
                return;
            }
            std::lock_guard<std::mutex> lock(mtx);
            fails.erase(ipKey);
        }

        std::string name = dh::cleanName(fromHexString(nameHex, 64));
        if (name.empty()) name = "User";
        bool isAdmin = false, grantedAdmin = false;
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (bannedKeys.count(userId)) {
                say(name + " tried to join but is banned");
                reply("ERR You are banned from this server.");
                return;
            }
            if (isAdminPw) {
                adminKeys[userId] = name;
                grantedAdmin = true;
                isAdmin = true;
            } else {
                isAdmin = adminKeys.count(userId) != 0;
            }
            if (!grantedAdmin && locked && !isAdmin) {
                say(name + " tried to join but the server is locked");
                reply("ERR The server is locked right now. Ask an admin to open it.");
                return;
            }
            if (isAdmin && adminKeys[userId] != name) {   // keep the shown name up to date
                adminKeys[userId] = name;
            }
        }
        if (grantedAdmin) {
            say(name + " became an admin");
            if (auditLog) auditLog(name + " became an admin (by admin password) [id " + userId.substr(0, 8) + "]");
            fireListsChanged();
            notify();
            reply("ERR ADMIN_GRANTED");   // the app tells them to join again with the normal password
            return;
        }
        if (!running) return;

        auto c = std::make_shared<Client>();
        c->name = name;
        c->userId = userId;
        c->admin = isAdmin;
        {   // a caster: marked by an admin (kept by identity key). A paid licence will be another way in, later.
            std::lock_guard<std::mutex> lock(mtx);
            c->caster = casterKeys.count(userId) != 0;
        }
        c->tcp = s;
        c->chan = chan;
        c->ip = peer.sin_addr;

        {
            std::lock_guard<std::mutex> lock(mtx);
            if (clients.size() >= static_cast<size_t>(maxUsers)) { reply("ERR The server is full."); return; }

            // Same user joining again: drop the older session
            for (auto& kv : clients) {
                if (kv.second->userId == c->userId) cvcShutdownBoth(kv.second->tcp);
            }

            c->id = nextId++;
            do { c->token = randomToken(); } while (clients.count(c->token));
            clients[c->token] = c;
            applyVideoLimit(*c);

            char key[17];
            std::snprintf(key, sizeof(key), "%016llx", static_cast<unsigned long long>(c->token));
            reply(std::string("OK ") + key + " " + std::to_string(c->id) + " " + tvccrypto::toHex(groupKey, sizeof(groupKey)) + " " + c->name);
            for (auto& kv : clients) reply(presenceLine(*kv.second));   // full list, including you
            reply(std::string("S\t") + (locked ? "1" : "0"));
            if (!allowVideo) reply("VP\t0");   // (clients assume video is allowed until told otherwise)
            if (tournament) reply("TN\t1");     // (and that the server is not in tournament mode)
            reply("SI\t" + tvccrypto::toHex(reinterpret_cast<const uint8_t*>(icon.data()), icon.size()));   // the server icon (may be empty)
            reply("SN\t" + serverName);   // the server name (may be empty). Sent only now: you had to know the password to get here
            broadcast(presenceLine(*c), c->token);
            say(c->name + " joined (" + std::to_string(clients.size()) + " connected)");
        }
        notify();

        deadline = Clock::time_point::max();   // joined: no more handshake limit
        cvcSetTimeoutMs(s, SO_RCVTIMEO, 45000);   // clients ping every 15 s
        while (readMessage(line)) {
            // Flood limit: a normal user sends about one message a second. Too many are ignored; someone who keeps
            // going anyway is disconnected (they can join again).
            double cost = (line.rfind("PIC", 0) == 0 || line.rfind("ICON", 0) == 0) ? kCtlPicCost : 1.0;
            bool allowedNow;
            bool tooMuch = false;
            {
                std::lock_guard<std::mutex> lock(mtx);
                allowedNow = c->ctlB.take(cost, Clock::now());
                tooMuch = c->ctlB.tokens < -kCtlKickDebt;
            }
            if (tooMuch) {
                say(c->name + " was disconnected for sending too many messages");
                c->send("K\tkick");
                break;
            }
            if (!allowedNow) continue;

            // PING just proves the client is still there. "RTT <ms>" is the client's measured ping: tell everybody.
            if (line == "VID 1" || line == "VID 0") {
                std::lock_guard<std::mutex> lock(mtx);
                if (clients.count(c->token)) c->wantsVideo = (line == "VID 1");
            }
            if (line == "FEED 1" || line == "FEED 0") {   // only casters can ask for the clean feeds (of everybody)
                std::lock_guard<std::mutex> lock(mtx);
                if (clients.count(c->token)) {
                    c->wantsFeed = (line == "FEED 1") && c->caster;
                    c->feedAll = c->wantsFeed;
                    c->feedFrom.clear();
                }
            }
            if (line.rfind("KEY ", 0) == 0) {   // a caster whose feed stalled: ask that player's program for a full picture
                const long id = std::strtol(line.c_str() + 4, nullptr, 10);
                std::lock_guard<std::mutex> lock(mtx);
                if (clients.count(c->token) && c->caster && tournament && id > 0) {
                    const auto now = Clock::now();
                    for (auto& kv : clients) {
                        Client& t = *kv.second;
                        if (t.id != static_cast<uint32_t>(id) || &t == c.get()) continue;
                        if (now - t.lastKeyReq >= std::chrono::milliseconds(500)) { t.lastKeyReq = now; t.send("KEYREQ"); }
                    }
                }
            }
            if (line == "FEEDSET" || line.rfind("FEEDSET ", 0) == 0) {   // a caster: only the feeds of these players (at most 4). A new one is
                // asked for a key frame at once, so the caster can start showing it without waiting for the next regular one.
                std::set<uint32_t> want;
                {
                    std::istringstream in(line.size() > 8 ? line.substr(8) : std::string());
                    long v;
                    while (want.size() < 4 && (in >> v)) if (v > 0 && v < 0x7fffffff) want.insert(static_cast<uint32_t>(v));
                }
                std::lock_guard<std::mutex> lock(mtx);
                if (clients.count(c->token) && c->caster) {
                    const auto now = Clock::now();
                    for (uint32_t id : want) {
                        if (c->feedFrom.count(id)) continue;
                        for (auto& kv : clients) {
                            Client& t = *kv.second;
                            if (t.id != id || &t == c.get()) continue;
                            if (now - t.lastKeyReq >= std::chrono::milliseconds(500)) { t.lastKeyReq = now; t.send("KEYREQ"); }
                        }
                    }
                    c->feedFrom = want;
                    c->feedAll = false;
                    c->wantsFeed = !want.empty();
                }
            }
            handleCommand(c, line, peer.sin_addr.s_addr);
            if (line.rfind("RTT ", 0) == 0) {
                long ms = std::strtol(line.c_str() + 4, nullptr, 10);
                if (ms >= 0 && ms < 10000) {
                    std::lock_guard<std::mutex> lock(mtx);
                    if (clients.count(c->token)) {
                        c->ping = static_cast<int>(ms);
                        broadcast("L\t" + std::to_string(c->id) + "\t" + std::to_string(ms), 0);
                    }
                }
            }
        }

        {
            std::lock_guard<std::mutex> lock(mtx);
            auto it = clients.find(c->token);
            if (it != clients.end()) {
                clients.erase(it);
                broadcast("Q\t" + std::to_string(c->id), 0);
            }
            say(c->name + " left (" + std::to_string(clients.size()) + " connected)");
        }
        notify();
    }

    void tcpLoop(std::shared_ptr<Impl> self) {
        while (running) {
            sockaddr_in peer{};
            cvcSockLen peerLen = sizeof(peer);
            SOCKET c = accept(listener, reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (c == INVALID_SOCKET) {
                if (!running) break;
                cvcSleepMs(50);
                continue;
            }
            if (connections >= kMaxConnections) { cvcCloseSocket(c); continue; }

            // Per-address limits, checked before any work is done for this connection
            const uint32_t ip = peer.sin_addr.s_addr;
            const char* refused = nullptr;
            {
                std::lock_guard<std::mutex> lock(mtx);
                auto now = Clock::now();
                if (ipStates.size() > 512) {   // forget addresses that have been quiet for a while
                    for (auto it = ipStates.begin(); it != ipStates.end();) {
                        if (it->second.open == 0 && now - it->second.joins.last > std::chrono::minutes(10)) it = ipStates.erase(it);
                        else ++it;
                    }
                }
                auto it = ipStates.find(ip);
                if (it == ipStates.end()) {
                    IpState st;
                    st.joins.setup(kJoinBurst, kJoinPerSecond);
                    it = ipStates.emplace(ip, st).first;
                }
                IpState& st = it->second;
                if (st.open >= kMaxConnectionsPerIp) refused = "too many open connections from one address";
                else if (!st.joins.take(1, now)) refused = "too many connection attempts from one address";
                else ++st.open;
                if (refused && now - lastLimitLog > std::chrono::seconds(30)) {
                    lastLimitLog = now;
                    say(std::string("Connection refused: ") + refused);
                }
            }
            if (refused) { cvcCloseSocket(c); continue; }

            ++connections;
            std::thread([self, c, ip] {
                self->handleConnection(c);
                std::lock_guard<std::mutex> lock(self->mtx);
                auto it = self->ipStates.find(ip);
                if (it != self->ipStates.end() && it->second.open > 0) --it->second.open;
            }).detach();
        }
    }

    void udpLoop() {
        char buf[kMaxPacketSize + 64];
        while (running) {
            sockaddr_in from{};
            cvcSockLen fromLen = sizeof(from);
            int n = recvfrom(udp, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &fromLen);
            if (n == SOCKET_ERROR) {
                if (!running) break;
                cvcSleepMs(1);
                continue;
            }
            if (n < kHeaderSize || n > kMaxPacketSize) continue;

            PacketHeader h;
            std::memcpy(&h, buf, sizeof(h));
            if (h.magic != kMagic || h.token == 0) continue;

            std::lock_guard<std::mutex> lock(mtx);
            auto it = clients.find(h.token);
            if (it == clients.end()) continue;                  // not joined: ignore
            Client& c = *it->second;
            if (from.sin_addr.s_addr != c.ip.s_addr) continue;  // key used from a different address: ignore
            c.udp = from;
            c.hasUdp = true;

            // Flood limits per user: what is over the limit is dropped, and the server owner sees a line now and then
            {
                auto now = Clock::now();
                bool ok = h.type == kAudio ? c.audioB.take(1, now)
                        : h.type == kVideo ? c.videoB.take(n, now)
                                           : c.miscB.take(1, now);
                if (!ok) {
                    if (now - c.lastThrottleLog > std::chrono::seconds(60)) {
                        c.lastThrottleLog = now;
                        say(c.name + " is sending too much data and is being limited");
                    }
                    continue;
                }
            }

            if (h.type == kPing) {
                // Ping: send the packet straight back (same payload) so the client can measure the round trip
                h.type = kPong;
                h.senderId = 0;
                h.token = 0;
                std::memcpy(buf, &h, sizeof(h));
                sendto(udp, buf, n, 0, reinterpret_cast<const sockaddr*>(&from), sizeof(from));
            } else if (h.type == kVideo) {
                // Camera video: nothing to look at, just pass it on to those who asked for it (never back to the sender)
                if (!tournament && !allowVideo) continue;   // an admin switched video off (the feeds of a tournament still work)
                int body = n - kHeaderSize - kAudioCounterBytes;
                if (body < kAudioTagBytes + kVideoHeaderBytes + 1 || body > kAudioTagBytes + kVideoHeaderBytes + kMaxVideoChunk) continue;
                // The sender can mark a video packet (in the header's seq field): bit 0 = also give it to the casters as a
                // clean feed, bit 1 = ONLY the casters (other players do not get it). Only real casters ever get a feed.
                const bool feed = (h.seq & kVideoFeed) != 0, casterOnly = (h.seq & kVideoCastersOnly) != 0;
                h.seq = 0;
                h.senderId = c.id;
                h.token = 0;
                std::memcpy(buf, &h, sizeof(h));
                for (auto& kv : clients) {
                    Client& o = *kv.second;
                    if (!o.hasUdp || &o == &c) continue;
                    const bool asFeed = tournament && o.caster && o.wantsFeed && (o.feedAll || o.feedFrom.count(c.id)) && (feed || casterOnly);   // feeds only exist in tournament mode
                    const bool normal = !tournament && o.wantsVideo && !casterOnly;                      // and there normal video does not
                    if (!asFeed && !normal) continue;
                    sendto(udp, buf, n, 0, reinterpret_cast<const sockaddr*>(&o.udp), sizeof(o.udp));
                }
            } else if (h.type == kAudio) {
                int body = n - kHeaderSize - kAudioCounterBytes;   // encrypted Opus + tag
                if (body < kAudioTagBytes + 1 || body > kAudioTagBytes + kMaxOpusBytes) continue;
                if (c.forceMuted || c.caster) continue;   // muted for everybody by an admin; casters never talk
                // Stamp the real sender, hide the session key, forward to everyone else
                h.senderId = c.id;
                h.token = 0;
                std::memcpy(buf, &h, sizeof(h));
                for (auto& kv : clients) {
                    Client& o = *kv.second;
                    if (!o.hasUdp) continue;
                    if (!echo && &o == &c) continue;
                    sendto(udp, buf, n, 0, reinterpret_cast<const sockaddr*>(&o.udp), sizeof(o.udp));
                }
            }
        }
    }
};

// ---------------------------------------------------------------------------
RelayServer::RelayServer() = default;
RelayServer::~RelayServer() { stop(); }

void RelayServer::setAuditLogger(std::function<void(const std::string&)> f) { auditLog_ = std::move(f); }
void RelayServer::setLogger(std::function<void(const std::string&)> log) { log_ = std::move(log); }
void RelayServer::setChangeNotifier(std::function<void()> notify) { changed_ = std::move(notify); }

bool RelayServer::running() const { return p_ && p_->running; }
uint16_t RelayServer::port() const { return p_ ? p_->port : 0; }

bool RelayServer::start(uint16_t port, bool echo, std::string& error) {
    if (p_) { error = "The server is already running."; return false; }
    if (g_ipSalt.empty()) { g_ipSalt.resize(16); tvccrypto::randomBytes(g_ipSalt.data(), g_ipSalt.size()); }
    if (password_.size() < kMinPasswordLength) {
        error = "Set a server password of at least " + std::to_string(kMinPasswordLength) + " characters first.";
        return false;
    }

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { error = "Network startup failed."; return false; }
#else
    signal(SIGPIPE, SIG_IGN);   // a client vanishing must not kill the server
#endif

    auto fail = [&](const std::string& msg, SOCKET a, SOCKET b) {
        if (a != INVALID_SOCKET) cvcCloseSocket(a);
        if (b != INVALID_SOCKET) cvcCloseSocket(b);
#ifdef _WIN32
        WSACleanup();
#endif
        error = msg;
        return false;
    };

    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (u == INVALID_SOCKET || l == INVALID_SOCKET) return fail("Could not create network sockets.", u, l);
    {   // video arrives in bursts and is sent on to every viewer: room for them avoids lost pieces
        int big = 4 * 1024 * 1024;
        setsockopt(u, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&big), sizeof(big));
        setsockopt(u, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&big), sizeof(big));
    }

#ifdef _WIN32
    // Windows quirk: without this, a client vanishing makes recvfrom() fail
    BOOL off = FALSE;
    DWORD bytesReturned = 0;
    WSAIoctl(u, SIO_UDP_CONNRESET, &off, sizeof(off), nullptr, 0, &bytesReturned, nullptr, nullptr);
#else
    int yes = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));   // restart without waiting for old connections
#endif

    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(u, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == SOCKET_ERROR ||
        bind(l, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == SOCKET_ERROR ||
        listen(l, SOMAXCONN) == SOCKET_ERROR) {
        return fail("Could not use port " + std::to_string(port) + ". Is another server already running on it?", u, l);
    }

    auto impl = std::make_shared<Impl>();
    impl->port = port;
    impl->echo = echo;
    impl->udp = u;
    impl->listener = l;
    impl->log = log_;
    impl->auditLog = auditLog_;
    impl->changed = changed_;
    impl->password = password_;
    impl->adminPassword = adminPassword_;
    impl->minClientVersion = minVersion_;
    impl->listsChanged = listsChanged_;
    impl->settingsChanged = settingsChanged_;
    impl->updateHandler = updateHandler_;
    impl->tournament = tournament_;
    impl->locked = locked_;
    impl->maxUsers = maxUsers_;
    impl->allowVideo = allowVideo_;
    impl->icon = icon_;
    impl->serverName = serverName_;
    {   // the permanent identity: the saved one, or a new one
        bool ok = false;
        tvccrypto::Bytes priv;
        if (!serverKeyHex_.empty() && tvccrypto::fromHex(serverKeyHex_, priv)) ok = impl->serverId.load(priv);
        if (!ok && !impl->serverId.generate()) return fail("Could not make the identity of the server.", u, l);
        impl->serverIdPub = impl->serverId.publicKey();
        tvccrypto::Bytes now = impl->serverId.exportPrivate();
        serverKeyHex_ = tvccrypto::toHex(now.data(), now.size());
        fingerprint_ = serverkey::hashHex(impl->serverIdPub);
    }
    for (auto& e : admins_) impl->adminKeys[e.userId] = e.name;
    for (auto& e : casters_) impl->casterKeys[e.userId] = e.name;
    for (auto& e : bans_) { impl->bannedKeys[e.userId] = e.name; if (!e.ip.empty()) impl->bannedIps[e.userId] = e.ip; }
    if (!tvccrypto::randomBytes(impl->groupKey, sizeof(impl->groupKey)))
        return fail("Could not set up encryption.", u, l);
    impl->running = true;
    impl->udpThread = std::thread([impl] { impl->udpLoop(); });
    impl->tcpThread = std::thread([impl] { impl->tcpLoop(impl); });
    p_ = impl;

    impl->say("Server started on port " + std::to_string(port) + " (UDP + TCP)" + (echo ? ", echo mode" : ""));
    return true;
}

void RelayServer::stop() {
    std::shared_ptr<Impl> s = std::move(p_);
    p_.reset();
    if (!s) return;

    s->running = false;
    {
        std::lock_guard<std::mutex> lock(s->mtx);
    }
    cvcCloseSocket(s->udp);        // wakes the audio thread
    cvcCloseSocket(s->listener);   // wakes the accept thread
    {
        std::lock_guard<std::mutex> lock(s->mtx);
        for (auto& kv : s->clients) cvcShutdownBoth(kv.second->tcp);   // ends every connection thread
    }
    if (s->udpThread.joinable()) s->udpThread.join();
    if (s->tcpThread.joinable()) s->tcpThread.join();

    // Connection threads finish by themselves
    for (int i = 0; i < 300 && s->connections > 0; ++i) cvcSleepMs(10);

    s->say("Server stopped");
#ifdef _WIN32
    WSACleanup();
#endif
}

std::vector<RelayServer::ClientInfo> RelayServer::clients() const {
    std::vector<ClientInfo> out;
    if (!p_) return out;
    std::lock_guard<std::mutex> lock(p_->mtx);
    auto now = Clock::now();
    for (const auto& kv : p_->clients) {
        ClientInfo ci;
        ci.id = kv.second->id;
        ci.name = kv.second->name;
        ci.userId = kv.second->userId;
        ci.admin = kv.second->admin;
        ci.forceMuted = kv.second->forceMuted;
        ci.caster = kv.second->caster;
        ci.pingMs = kv.second->ping;
        ci.udpOk = kv.second->hasUdp;
        ci.video = kv.second->wantsVideo;
        {
            const std::string& inf = kv.second->info;
            size_t a = inf.find('|');
            size_t b = a == std::string::npos ? a : inf.find('|', a + 1);
            ci.version = inf.substr(0, a);
            if (a != std::string::npos) ci.audio = inf.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
            if (b != std::string::npos) ci.quality = std::atoi(inf.c_str() + b + 1);
        }
        ci.secondsOnline = std::chrono::duration_cast<std::chrono::seconds>(now - kv.second->joined).count();
        out.push_back(ci);
    }
    return out;
}

void RelayServer::setPassword(const std::string& pw) {
    password_ = pw;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->password = pw;
}

void RelayServer::setIpSalt(const std::string& hex) {
    tvccrypto::Bytes b;
    if (hex.size() >= 16 && tvccrypto::fromHex(hex, b)) g_ipSalt = b;
}

void RelayServer::setMinClientVersion(const std::string& v) {
    minVersion_ = v;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->minClientVersion = v;
}

void RelayServer::setAdminPassword(const std::string& pw) {
    adminPassword_ = pw;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->adminPassword = pw;
}

void RelayServer::setAdmins(const std::vector<KeyEntry>& list) {
    admins_ = list;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->adminKeys.clear();
    for (auto& e : list) p_->adminKeys[e.userId] = e.name;
}

void RelayServer::setCasters(const std::vector<KeyEntry>& list) {
    casters_ = list;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->casterKeys.clear();
    for (auto& e : list) p_->casterKeys[e.userId] = e.name;
    for (auto& kv : p_->clients) {   // a change made in the file or the list applies to people who are online now
        const bool want = p_->casterKeys.count(kv.second->userId) != 0;
        if (kv.second->caster != want) {
            kv.second->caster = want;
            if (!want) kv.second->wantsFeed = false;
            p_->broadcast(presenceLine(*kv.second), 0);
        }
    }
}

std::vector<RelayServer::KeyEntry> RelayServer::casters() const {
    if (!p_) return casters_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    std::vector<KeyEntry> out;
    for (auto& kv : p_->casterKeys) out.push_back({kv.first, kv.second});
    return out;
}

void RelayServer::setBans(const std::vector<KeyEntry>& list) {
    bans_ = list;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->bannedKeys.clear();
    p_->bannedIps.clear();
    for (auto& e : list) { p_->bannedKeys[e.userId] = e.name; if (!e.ip.empty()) p_->bannedIps[e.userId] = e.ip; }
}

std::vector<RelayServer::KeyEntry> RelayServer::admins() const {
    if (!p_) return admins_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    std::vector<KeyEntry> out;
    for (auto& kv : p_->adminKeys) out.push_back({kv.first, kv.second});
    return out;
}

std::vector<RelayServer::KeyEntry> RelayServer::bans() const {
    if (!p_) return bans_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    std::vector<KeyEntry> out;
    for (auto& kv : p_->bannedKeys) {
        auto ip = p_->bannedIps.find(kv.first);
        out.push_back({kv.first, kv.second, ip == p_->bannedIps.end() ? std::string() : ip->second});
    }
    return out;
}

void RelayServer::setListsChangedNotifier(std::function<void()> notify) {
    listsChanged_ = notify;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->listsChanged = std::move(notify);
}

void RelayServer::revokeAdmin(const std::string& userId) {
    if (!p_) {
        for (size_t i = 0; i < admins_.size(); ++i) if (admins_[i].userId == userId) { admins_.erase(admins_.begin() + i); break; }
        return;
    }
    {
        std::lock_guard<std::mutex> lock(p_->mtx);
        p_->adminKeys.erase(userId);
        for (auto& kv : p_->clients) {
            if (kv.second->userId == userId && kv.second->admin) {
                kv.second->admin = false;
                p_->broadcast(presenceLine(*kv.second), 0);
            }
        }
    }
    p_->fireListsChanged();
}

void RelayServer::unban(const std::string& userId) {
    if (!p_) {
        for (size_t i = 0; i < bans_.size(); ++i) if (bans_[i].userId == userId) { bans_.erase(bans_.begin() + i); break; }
        return;
    }
    { std::lock_guard<std::mutex> lock(p_->mtx); p_->bannedKeys.erase(userId); p_->bannedIps.erase(userId); }
    p_->fireListsChanged();
}

void RelayServer::ban(uint32_t id) {
    if (!p_) return;
    std::string name;
    {
        std::lock_guard<std::mutex> lock(p_->mtx);
        auto t = p_->findById(id);
        if (!t) return;
        name = t->name;
        p_->bannedKeys[t->userId] = t->name;
        p_->bannedIps[t->userId] = ipText(t->ip);
        t->send("K\tban");
        cvcShutdownBoth(t->tcp);
    }
    p_->say(name + " was banned by the server");
    p_->fireListsChanged();
}

void RelayServer::setLocked(bool on) {
    locked_ = on;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->locked = on;
    p_->broadcast(std::string("S\t") + (on ? "1" : "0"), 0);
}

void RelayServer::setMaxUsers(int n) {
    n = std::max(1, std::min(kHardMaxUsers, n));
    maxUsers_ = n;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->maxUsers = n;
}

void RelayServer::setTournamentMode(bool on) {
    tournament_ = on;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->applyTournamentLocked(on);
}

bool RelayServer::tournamentMode() const {
    if (!p_) return tournament_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->tournament;
}

void RelayServer::setIcon(const std::string& jpeg) {
    std::string data = (jpeg.size() <= static_cast<size_t>(kMaxPicBytes) && pictureBytesOk(jpeg)) ? jpeg : std::string();
    icon_ = data;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->icon = data;
    p_->broadcast("SI\t" + tvccrypto::toHex(reinterpret_cast<const uint8_t*>(data.data()), data.size()), 0);
}

void RelayServer::setServerName(const std::string& name) {
    std::string nm = cleanServerName(name);
    serverName_ = nm;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->serverName = nm;
    p_->broadcast("SN\t" + nm, 0);
}

std::string RelayServer::serverName() const {
    if (!p_) return serverName_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->serverName;
}

std::string RelayServer::icon() const {
    if (!p_) return icon_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->icon;
}

std::string RelayServer::password() const {
    if (!p_) return password_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->password;
}

void RelayServer::setSettingsChangedNotifier(std::function<void()> notify) {
    settingsChanged_ = notify;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->settingsChanged = std::move(notify);
}

void RelayServer::setUpdateHandler(std::function<void()> handler) {
    updateHandler_ = handler;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->updateHandler = std::move(handler);
}

void RelayServer::setServerKey(const std::string& privateKeyHex) { serverKeyHex_ = privateKeyHex; }
std::string RelayServer::serverKeyHex() const { return serverKeyHex_; }
std::string RelayServer::fingerprintHash() const { return fingerprint_; }

void RelayServer::setAllowVideo(bool on) {
    allowVideo_ = on;
    if (!p_) return;
    std::lock_guard<std::mutex> lock(p_->mtx);
    p_->allowVideo = on;
    p_->broadcast(std::string("VP\t") + (on ? "1" : "0"), 0);
}

bool RelayServer::allowVideo() const {
    if (!p_) return allowVideo_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->allowVideo;
}

int RelayServer::maxUsers() const {
    if (!p_) return maxUsers_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->maxUsers;
}

bool RelayServer::locked() const {
    if (!p_) return locked_;
    std::lock_guard<std::mutex> lock(p_->mtx);
    return p_->locked;
}

bool RelayServer::setCasterById(uint32_t id, bool on) {
    if (!p_) return false;
    std::string who;
    {
        std::lock_guard<std::mutex> lock(p_->mtx);
        auto t = p_->findById(id);
        if (!t) return false;
        t->caster = on;
        if (on) p_->casterKeys[t->userId] = t->name; else { p_->casterKeys.erase(t->userId); t->wantsFeed = false; }
        who = t->name;
        p_->broadcast(presenceLine(*t), 0);
    }
    p_->say(who + (on ? " was made a caster by the server" : " is no longer a caster (server)"));
    p_->fireListsChanged();
    p_->notify();
    return true;
}

void RelayServer::kick(uint32_t id) {
    if (!p_) return;
    std::string name;
    {
        std::lock_guard<std::mutex> lock(p_->mtx);
        for (auto& kv : p_->clients) {
            if (kv.second->id == id) {
                name = kv.second->name;
                kv.second->send("K\tkick");
                cvcShutdownBoth(kv.second->tcp);   // the connection thread then removes them
            }
        }
    }
    if (!name.empty()) p_->say(name + " was removed by the server");
}
