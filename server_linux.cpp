// Competitive VC - headless server for Linux and Docker (the Windows program with the window is server_gui.cpp).
//
//   cvc-server                     run the server (settings come from environment variables)
//   cvc-server status              who is connected, with ping and details (the "User info" window)
//   cvc-server admins | bans       list admins / banned users
//   cvc-server revoke <id>         take admin rights away (the first letters of the id are enough)
//   cvc-server unban <id>          lift a ban
//
// Environment variables:
//   CVC_PASSWORD        join password, at least 8 characters recommended (6 is the minimum)
//   CVC_ADMIN_PASSWORD  typed instead of the join password it makes a user an admin; at least 8 characters,
//                       different from CVC_PASSWORD (optional)
//   CVC_PORT            default 40000 (TCP and UDP)
//   CVC_MAX_USERS       how many people can be connected at once, 1-32 (default 8)
//   CVC_DATA            folder for admins, bans and status (default /data: mount a volume there)
//   CVC_ECHO            1 = send your own audio back (for testing)
//   CVC_TOURNAMENT      1 = tournament mode: no normal video, only the clean feeds for casters; admins are told the server does not update. (Admins can also switch it from a client.) (The Docker server is updated
//                       from outside by Watchtower: stop that one too, see README-docker.md.)
//
// Network addresses are never shown, logged or saved as readable text.

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <sys/stat.h>

#include "crypto.h"
#include "protocol.h"
#include "server_core.h"
#include "serverkey.h"
#include "version.h"

namespace {

std::atomic<bool> g_stop{false};
void onSignal(int) { g_stop = true; }

std::string env(const char* name, const std::string& fallback = "") {
    const char* v = std::getenv(name);
    return (v && *v) ? std::string(v) : fallback;
}

std::string g_data;
std::string path(const char* file) { return g_data + "/" + file; }

long long mtimeOf(const std::string& p) {
    struct stat st;
    return stat(p.c_str(), &st) == 0 ? static_cast<long long>(st.st_mtime) * 1000000000LL + st.st_mtim.tv_nsec : 0;
}

std::string readAll(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void writeAtomic(const std::string& p, const std::string& text) {
    std::string tmp = p + ".tmp";
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); f << text; }
    std::rename(tmp.c_str(), p.c_str());
}

std::string cleanField(std::string s) {
    for (char& c : s) if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    return s;
}

std::vector<RelayServer::KeyEntry> loadList(const char* file) {
    std::vector<RelayServer::KeyEntry> out;
    std::istringstream in(readAll(path(file)));
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> f;
        size_t st = 0;
        for (;;) {
            size_t t = line.find('\t', st);
            if (t == std::string::npos) { f.push_back(line.substr(st)); break; }
            f.push_back(line.substr(st, t - st));
            st = t + 1;
        }
        if (!f[0].empty()) out.push_back({f[0], f.size() > 1 ? f[1] : "", f.size() > 2 ? f[2] : ""});
    }
    return out;
}

std::string listText(const std::vector<RelayServer::KeyEntry>& list) {
    std::string t = "# id <TAB> name <TAB> address hash (bans only). Delete a line to remove it; the server notices within seconds.\n";
    for (const auto& e : list) t += e.userId + "\t" + cleanField(e.name) + "\t" + e.ip + "\n";
    return t;
}

std::string timestamp() {
    time_t t = time(nullptr);
    tm lt{};
    localtime_r(&t, &lt);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &lt);
    return buf;
}

std::string duration(long long s) {
    long long h = s / 3600, m = (s / 60) % 60;
    return h > 0 ? std::to_string(h) + " h " + std::to_string(m) + " min" : std::to_string(m) + " min " + std::to_string(s % 60) + " s";
}

std::string statusText(RelayServer& server) {
    auto clients = server.clients();
    std::string t = "Competitive VC server " TVC_VERSION " - " + std::to_string(clients.size()) + " of " +
                    std::to_string(server.maxUsers()) + " connected" +
                    (server.locked() ? " (locked)" : "") + "\n";
    static const char* q[] = {"Normal (32 kbit/s)", "High (48 kbit/s)", "Max (64 kbit/s)", "Ultra (96 kbit/s)", "Studio (128 kbit/s)", "Extreme (192 kbit/s)", "Insane (256 kbit/s)"};
    for (const auto& c : clients) {
        t += "\n" + c.name + (c.admin ? "  [admin]" : "") + (c.caster ? "  [caster]" : "") + (c.forceMuted ? "  [muted by admin]" : "") + "\n";
        t += "    Online: " + duration(c.secondsOnline) + "     Ping: " + (c.pingMs >= 0 ? std::to_string(c.pingMs) + " ms" : "?") + "\n";
        t += "    Version: " + (c.version.empty() ? std::string("?") : c.version) + "     Voice quality: " + q[c.quality < 0 || c.quality > 6 ? 1 : c.quality] + "\n";
        t += "    Sound: " + (c.audio.empty() ? std::string("?") : c.audio) + "\n";
        t += std::string("    Audio connection: ") + (c.udpOk ? "working" : "not yet (UDP port blocked?)") + "     Video: " + (c.video ? "receiving" : "off") + "\n";
        t += "    ID: " + c.userId.substr(0, 8) + "\n";
    }
    return t;
}

// ---- command line helpers (they edit the files; the running server notices) ----
int printList(const char* file, bool bans) {
    auto list = loadList(file);
    if (list.empty()) std::printf("%s\n", bans ? "Nobody is banned." : (std::string(file) == "casters.txt" ? "There are no casters." : "There are no admins."));
    for (const auto& e : list) std::printf("%s  %s%s\n", e.userId.substr(0, 8).c_str(), e.name.c_str(), (bans && !e.ip.empty()) ? "  (address banned too)" : "");
    return 0;
}

int removeFrom(const char* file, const std::string& prefix, const char* what) {
    if (prefix.size() < 4) { std::fprintf(stderr, "Give at least the first 4 letters of the id (see the list).\n"); return 1; }
    auto list = loadList(file);
    std::vector<RelayServer::KeyEntry> keep;
    int hits = 0;
    for (const auto& e : list) {
        if (e.userId.compare(0, prefix.size(), prefix) == 0) ++hits; else keep.push_back(e);
    }
    if (hits == 0) { std::fprintf(stderr, "No match for '%s'.\n", prefix.c_str()); return 1; }
    if (hits > 1) { std::fprintf(stderr, "'%s' matches %d entries: type more of the id.\n", prefix.c_str(), hits); return 1; }
    writeAtomic(path(file), listText(keep));
    std::printf("%s. The server applies it within a few seconds.\n", what);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    g_data = env("CVC_DATA", "/data");
    mkdir(g_data.c_str(), 0755);

    std::string cmd = argc > 1 ? argv[1] : "run";
    if (cmd == "status") { std::fputs(readAll(path("status.txt")).c_str(), stdout); return 0; }
    if (cmd == "admins") return printList("admins.txt", false);
    if (cmd == "bans") return printList("bans.txt", true);
    if (cmd == "casters") return printList("casters.txt", false);
    if (cmd == "caster" && argc > 2) {   // make someone who is online now a caster (see "status" for the id)
        std::string prefix = argv[2];
        if (prefix.size() < 4) { std::fprintf(stderr, "Give at least the first 4 letters of the id (see 'status').\n"); return 1; }
        auto online = loadList("online.txt");
        std::vector<RelayServer::KeyEntry> hits;
        for (const auto& e : online) if (e.userId.compare(0, prefix.size(), prefix) == 0) hits.push_back(e);
        if (hits.empty()) { std::fprintf(stderr, "Nobody online has an id starting with '%s'.\n", prefix.c_str()); return 1; }
        if (hits.size() > 1) { std::fprintf(stderr, "'%s' matches %zu people: type more of the id.\n", prefix.c_str(), hits.size()); return 1; }
        auto list = loadList("casters.txt");
        for (const auto& e : list) if (e.userId == hits[0].userId) { std::printf("%s is already a caster.\n", hits[0].name.c_str()); return 0; }
        list.push_back(hits[0]);
        writeAtomic(path("casters.txt"), listText(list));
        std::printf("%s is now a caster. The server applies it within a few seconds.\n", hits[0].name.c_str());
        return 0;
    }
    if (cmd == "uncaster" && argc > 2) return removeFrom("casters.txt", argv[2], "Caster role removed");
    if (cmd == "revoke" && argc > 2) return removeFrom("admins.txt", argv[2], "Admin rights removed");
    if (cmd == "unban" && argc > 2) return removeFrom("bans.txt", argv[2], "Ban lifted");
    if (cmd != "run") { std::fprintf(stderr, "Usage: cvc-server [run|status|admins|bans|casters|caster <id>|revoke <id>|unban <id>|uncaster <id>]\n"); return 1; }

    std::string password = env("CVC_PASSWORD"), adminPassword = env("CVC_ADMIN_PASSWORD");
    if (password.size() < kMinPasswordLength) {
        std::fprintf(stderr, "Set CVC_PASSWORD to a join password of at least %zu characters.\n", kMinPasswordLength);
        return 2;
    }
    if (password.size() < kMinNewPasswordLength)
        std::fprintf(stderr, "Warning: CVC_PASSWORD has fewer than %zu characters. It still works, but a longer one is safer.\n", kMinNewPasswordLength);
    if (!adminPassword.empty() && (adminPassword.size() < 8 || adminPassword == password)) {
        std::fprintf(stderr, "CVC_ADMIN_PASSWORD must have at least 8 characters and differ from CVC_PASSWORD: admin by password is OFF.\n");
        adminPassword.clear();
    }
    int port = std::atoi(env("CVC_PORT", "40000").c_str());
    if (port < 1 || port > 65535) { std::fprintf(stderr, "CVC_PORT must be 1-65535.\n"); return 2; }

    bool tournamentOn = env("CVC_TOURNAMENT") == "1";   // an admin can switch it from a client (kept in settings.txt)
    bool allowVideo = true;   // an admin can switch video off from the client (kept in settings.txt)
    int maxUsers = std::atoi(env("CVC_MAX_USERS", "8").c_str());
    if (maxUsers < 1 || maxUsers > RelayServer::kHardMaxUsers) {
        std::fprintf(stderr, "CVC_MAX_USERS must be 1-%d: using 8.\n", RelayServer::kHardMaxUsers);
        maxUsers = RelayServer::kDefaultMaxUsers;
    }

    // Settings an admin changed from the client (max users, join password) are kept in settings.txt and win over the
    // environment variables above. Delete that file to go back to the values in the compose file.
    {
        std::istringstream in(readAll(path("settings.txt")));
        std::string ln;
        while (std::getline(in, ln)) {
            while (!ln.empty() && (ln.back() == '\r' || ln.back() == '\n')) ln.pop_back();
            if (ln.rfind("maxusers=", 0) == 0) {
                int n = std::atoi(ln.c_str() + 9);
                if (n >= 1 && n <= RelayServer::kHardMaxUsers) maxUsers = n;
            } else if (ln.rfind("video=", 0) == 0) {
                allowVideo = ln.substr(6) != "0";
            } else if (ln.rfind("tournament=", 0) == 0) {
                tournamentOn = ln.substr(11) == "1";
            } else if (ln.rfind("password=", 0) == 0) {
                std::string pw = ln.substr(9);
                if (pw.size() >= kMinPasswordLength && pw != adminPassword) password = pw;
            }
        }
    }

    setvbuf(stdout, nullptr, _IOLBF, 0);
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    RelayServer server;
    std::mutex logMtx;
    server.setLogger([&](const std::string& line) {
        std::lock_guard<std::mutex> l(logMtx);
        std::printf("%s  %s\n", timestamp().c_str(), line.c_str());
    });

    // Everything admins do is also kept in audit.log (it stays after a restart; docker logs do not). At most 1 MB: the old file
    // is kept as audit.log.1.
    server.setAuditLogger([&](const std::string& line) {
        std::lock_guard<std::mutex> l(logMtx);
        const std::string f = path("audit.log");
        struct stat st;
        if (stat(f.c_str(), &st) == 0 && st.st_size > 1000000) std::rename(f.c_str(), (f + ".1").c_str());
        std::ofstream o(f, std::ios::app);
        o << timestamp() << "  " << cleanField(line) << "\n";
        chmod(f.c_str(), 0600);
    });

    // secret that makes the saved address hashes of bans unreadable (made once)
    std::string salt = readAll(path("ipsalt.txt"));
    while (!salt.empty() && (salt.back() == '\n' || salt.back() == '\r')) salt.pop_back();
    if (salt.size() < 32) {
        uint8_t raw[16];
        tvccrypto::randomBytes(raw, sizeof(raw));
        salt = tvccrypto::toHex(raw, sizeof(raw));
        writeAtomic(path("ipsalt.txt"), salt + "\n");
        chmod(path("ipsalt.txt").c_str(), 0600);
    }
    server.setIpSalt(salt);

    server.setTournamentMode(tournamentOn);
    server.setMaxUsers(maxUsers);
    server.setAllowVideo(allowVideo);
    server.setPassword(password);
    server.setAdminPassword(adminPassword);
    server.setMinClientVersion(TVC_VERSION);   // everyone must run at least this server's own version
    {
        std::string nm = readAll(path("name.txt"));   // the server name (an admin can change it from a client)
        if (nm.empty()) nm = env("CVC_NAME");
        server.setServerName(nm);
    }
    server.setIcon(readAll(path("icon.jpg")));   // the server icon (an admin can change it from a client; you can also replace this file)
    server.setAdmins(loadList("admins.txt"));
    server.setBans(loadList("bans.txt"));
    server.setCasters(loadList("casters.txt"));

    std::atomic<long long> adminsMtime{0}, bansMtime{0}, castersMtime{0};
    std::mutex fileMtx;
    auto saveLists = [&] {
        std::lock_guard<std::mutex> l(fileMtx);
        writeAtomic(path("admins.txt"), listText(server.admins()));
        writeAtomic(path("bans.txt"), listText(server.bans()));
        writeAtomic(path("casters.txt"), listText(server.casters()));
        castersMtime = mtimeOf(path("casters.txt"));
        adminsMtime = mtimeOf(path("admins.txt"));
        bansMtime = mtimeOf(path("bans.txt"));
    };
    server.setListsChangedNotifier(saveLists);
    server.setSettingsChangedNotifier([&] {   // an admin changed the max users or the join password from a client
        std::lock_guard<std::mutex> l(fileMtx);
        writeAtomic(path("settings.txt"), "maxusers=" + std::to_string(server.maxUsers()) + "\nvideo=" + (server.allowVideo() ? "1" : "0") + "\ntournament=" + (server.tournamentMode() ? "1" : "0") + "\npassword=" + server.password() + "\n");
        chmod(path("settings.txt").c_str(), 0600);
        writeAtomic(path("name.txt"), server.serverName() + "\n");
        std::string icon = server.icon();
        if (icon.empty()) std::remove(path("icon.jpg").c_str());
        else writeAtomic(path("icon.jpg"), icon);
    });
    // (no update handler: the Docker server updates itself through Watchtower, so admins are told that)

    // The identity of this server: made once, kept in server.key. Clients remember its fingerprint and warn if it ever changes.
    std::string keyHex = readAll(path("server.key"));
    while (!keyHex.empty() && (keyHex.back() == '\n' || keyHex.back() == '\r' || keyHex.back() == ' ')) keyHex.pop_back();
    server.setServerKey(keyHex);

    std::string err;
    if (!server.start(static_cast<uint16_t>(port), env("CVC_ECHO") == "1", err)) {
        std::fprintf(stderr, "Could not start: %s\n", err.c_str());
        return 1;
    }
    if (server.serverKeyHex() != keyHex) {
        writeAtomic(path("server.key"), server.serverKeyHex() + "\n");
        chmod(path("server.key").c_str(), 0600);
    }
    std::printf("%s  Server identity: %s\n", timestamp().c_str(), serverkey::text(server.fingerprintHash()).c_str());
    saveLists();
    std::printf("%s  Competitive VC server %s is running. Max users: %d. Admin by password: %s.\n", timestamp().c_str(), TVC_VERSION,
                maxUsers, adminPassword.empty() ? "off" : "on");

    std::string lastStatus;
    while (!g_stop) {
        std::this_thread::sleep_for(std::chrono::seconds(2));

        // The command line (cvc-server revoke / unban) edits the files: apply what was removed
        {
            std::lock_guard<std::mutex> l(fileMtx);
            if (mtimeOf(path("admins.txt")) != adminsMtime) {
                adminsMtime = mtimeOf(path("admins.txt"));
                auto want = loadList("admins.txt");
                for (const auto& cur : server.admins()) {
                    bool keep = false;
                    for (const auto& w : want) if (w.userId == cur.userId) keep = true;
                    if (!keep) { fileMtx.unlock(); server.revokeAdmin(cur.userId); fileMtx.lock(); }
                }
            }
            if (mtimeOf(path("casters.txt")) != castersMtime) {   // cvc-server uncaster <id> removed someone
                castersMtime = mtimeOf(path("casters.txt"));
                server.setCasters(loadList("casters.txt"));
            }
            if (mtimeOf(path("bans.txt")) != bansMtime) {
                bansMtime = mtimeOf(path("bans.txt"));
                auto want = loadList("bans.txt");
                for (const auto& cur : server.bans()) {
                    bool keep = false;
                    for (const auto& w : want) if (w.userId == cur.userId) keep = true;
                    if (!keep) { fileMtx.unlock(); server.unban(cur.userId); fileMtx.lock(); }
                }
            }
        }

        std::string st = statusText(server);
        if (st != lastStatus) {
            lastStatus = st;
            writeAtomic(path("status.txt"), st);
            std::string on;   // who is online with the full id: "cvc-server caster <id>" looks people up here
            for (const auto& c : server.clients()) on += c.userId + "\t" + cleanField(c.name) + "\t\n";
            writeAtomic(path("online.txt"), on);
        }
    }

    std::printf("%s  Stopping...\n", timestamp().c_str());
    server.stop();
    return 0;
}
