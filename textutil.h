#pragma once
// Competitive VC - small text helpers (no platform code, builds everywhere).

#include <string>

namespace dh {

std::string trim(const std::string& s);
bool onlySafeChars(const std::string& s);      // letters, digits, - _ .  (ids, tokens, hashes)
std::string cleanName(const std::string& s);   // safe to display and to send in a tab-separated line

}  // namespace dh
