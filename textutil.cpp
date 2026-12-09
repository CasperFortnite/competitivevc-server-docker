// Competitive VC - text helpers shared by the server (all platforms) and the Discord code.

#include "textutil.h"

#include <cctype>

namespace dh {

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool onlySafeChars(const std::string& s) {
    for (unsigned char ch : s) {
        if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')) return false;
    }
    return true;
}

std::string cleanName(const std::string& in) {
    std::string s;
    for (unsigned char ch : in) {
        if (ch < 0x20 || ch == 0x7F) continue;
        s += static_cast<char>(ch);
    }
    s = trim(s);
    if (s.size() > 32) {
        size_t cut = 32;
        while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;  // don't split a character
        s.resize(cut);
    }
    return s.empty() ? std::string("User") : s;
}

}  // namespace dh
