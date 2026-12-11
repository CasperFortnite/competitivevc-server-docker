#pragma once
// Competitive VC - the relay server as a reusable piece.
// Used by server.cpp (console) and server_gui.cpp (window).
//
// UDP port N : audio relay. Every audio packet must carry a session key.
// TCP port N : joining and the user list. A client proves who it is by signing the handshake with its
//              own identity key (no accounts, no login service), sends the server password and gets a
//              session key. A separate admin password lets a user become an admin of this server.
//
// Flood limits (constants at the top of server_core.cpp; far above normal use): per address at most 8 open connections and
// 30 connection attempts at once, then 1 per second; a join must finish within 15 seconds; per user audio 250 packets/s,
// video 2.5 MB/s, other small packets 20/s, control messages 10/s (a profile picture counts as 10). Too much is dropped; a user
// who keeps flooding the control connection is disconnected.

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

constexpr size_t kMinPasswordLength = 6;      // a server with a shorter password does not start (older servers may still use 6 or 7)
constexpr size_t kMinNewPasswordLength = 8;   // a password that is set now (from a client, or in the Windows server window) needs this

class RelayServer {
public:
    struct ClientInfo {
        uint32_t id = 0;
        std::string name;
        std::string userId;       // the user's identity id (stable between joins)
        bool admin = false;
        bool forceMuted = false;
        bool caster = false;      // a caster: always muted, may receive the clean feeds
        // What the client reports about itself (never an address): shown in the server window
        int pingMs = -1;
        std::string version, audio;   // client version, sound system and buffer size
        int quality = 1;              // voice quality 0 normal, 1 high, 2 max, 3-6 ultra/studio/extreme/insane
        bool udpOk = false;           // audio packets are arriving
        bool video = false;           // receiving video
        long long secondsOnline = 0;
    };
    struct KeyEntry { std::string userId, name, ip; };   // an admin, or a banned user (a ban covers the key and the IP address it had)

    RelayServer();
    ~RelayServer();
    RelayServer(const RelayServer&) = delete;
    RelayServer& operator=(const RelayServer&) = delete;

    // One line of text per event ("Casper joined (2 connected)"). Called from background
    // threads, so keep it short (queue the text, wake a window). Set before start().
    void setLogger(std::function<void(const std::string&)> log);
    // Called for everything an admin does (kick, ban, mute, settings, password change...), with the admin's short identity id.
    // The Linux server keeps these lines in audit.log.
    void setAuditLogger(std::function<void(const std::string&)> log);

    // Called (from a background thread) when someone joins or leaves.
    void setChangeNotifier(std::function<void()> notify);

    // The server password is mandatory: start() refuses to run without one. Can be changed while running
    // (it applies to the next user who joins).
    void setPassword(const std::string& password);
    // The admin password lets a user "become admin" once; their identity is then remembered in the admin list.
    // Empty = nobody can become admin.
    void setAdminPassword(const std::string& password);
    // Clients older than this version (like "1.2.0") are refused with "UPDATE_REQUIRED". Empty = accept all.
    void setMinClientVersion(const std::string& version);
    // Secret (hex) that makes the saved address hashes of bans unreadable; keep it in the server settings.
    void setIpSalt(const std::string& hex);
    // Admin and ban lists (loaded from / saved to the server settings by the window).
    void setAdmins(const std::vector<KeyEntry>& list);
    void setBans(const std::vector<KeyEntry>& list);
    // Casters: people (by identity key) who may receive the clean feeds that players share in tournaments. An admin gives
    // the role from the client; it is saved with the other lists. (A paid licence will be a second way, later.)
    void setCasters(const std::vector<KeyEntry>& list);
    std::vector<KeyEntry> casters() const;
    std::vector<KeyEntry> admins() const;
    std::vector<KeyEntry> bans() const;
    // Called (from a background thread) when the admin or ban list changed, so it can be saved.
    void setListsChangedNotifier(std::function<void()> notify);
    void revokeAdmin(const std::string& userId);
    void unban(const std::string& userId);
    // Banned from the window by a connected user's id (also disconnects them).
    void ban(uint32_t id);
    void setLocked(bool on);   // nobody new can join (admins still can)
    bool locked() const;
    // How many people can be connected at once (1-32, default 8). Works while running; people who are
    // already connected are not removed when it is lowered, new ones are refused until there is room.
    static constexpr int kDefaultMaxUsers = 8, kHardMaxUsers = 32;
    void setMaxUsers(int n);
    int maxUsers() const;

    // Video (camera and screen share) allowed on this server. Default yes. When switched off the server drops all video
    // packets and tells every client (they stop their camera / share). Admins can change it from the client.
    void setAllowVideo(bool on);
    bool allowVideo() const;

    // The server icon: a small picture (64x64 JPEG, at most 3600 bytes) that every client shows next to the server.
    // Admins change it from the client; the settings-changed notifier below is called, then read it with icon() to save it.
    // An empty string removes it. Anything that is not a small JPEG/PNG is ignored.
    void setIcon(const std::string& jpeg);
    std::string icon() const;

    // The server name: shown by every client that has joined (never before the password was accepted). Admins can change it
    // from a client (the settings-changed notifier is called, then read it with serverName() to save it). At most 40 characters.
    void setServerName(const std::string& name);
    std::string serverName() const;

    // --- Settings an admin can change from the client (max users, join password, update the server) ---
    std::string password() const;   // the join password in use
    // Called (from a background thread) after an admin changed the max users or the join password, so the
    // window / the config can save the new values (read them with maxUsers() and password()).
    void setSettingsChangedNotifier(std::function<void()> notify);
    // Called (from a background thread) when an admin asks the server to check for a new version and install it.
    // Not set = this server cannot update itself from here (the admin is told so).
    void setUpdateHandler(std::function<void()> handler);
    // Tournament mode: the server must not update (admins who ask for an update are told so). Works while running.
    void setTournamentMode(bool on);
    bool tournamentMode() const;

    // The permanent identity of this server (see serverkey.h). Give it the private key you saved last time (hex, 192 characters);
    // without one, or if it is not valid, start() makes a new one. After start(), serverKeyHex() is the key in use: save it
    // (when it differs from what you passed in) so the server keeps the same identity after a restart.
    void setServerKey(const std::string& privateKeyHex);
    std::string serverKeyHex() const;
    std::string fingerprintHash() const;   // the full fingerprint (64 hex characters) of the identity in use; empty before start()

    // Opens UDP + TCP on the port. On failure returns false and fills 'error'.
    bool start(uint16_t port, bool echo, std::string& error);

    // Disconnects everybody and closes the ports. Safe to call when not running.
    void stop();

    bool running() const;
    uint16_t port() const;
    std::vector<ClientInfo> clients() const;

    // Disconnects one user (they can join again).
    void kick(uint32_t id);

    // Gives or takes the caster role from the server itself (the server window, or the command line on Linux).
    bool setCasterById(uint32_t id, bool on);

private:
    struct Impl;
    std::shared_ptr<Impl> p_;
    std::function<void(const std::string&)> log_, auditLog_;
    std::function<void()> changed_;
    std::string password_, adminPassword_, minVersion_, icon_, serverName_;
    std::vector<KeyEntry> admins_, bans_, casters_;
    std::function<void()> listsChanged_;
    std::function<void()> settingsChanged_;
    std::function<void()> updateHandler_;
    bool tournament_ = false;
    bool locked_ = false;
    int maxUsers_ = kDefaultMaxUsers;
    bool allowVideo_ = true;
    std::string serverKeyHex_, fingerprint_;
};
