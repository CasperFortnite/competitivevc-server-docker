#pragma once
// Competitive VC - the version number and where updates come from.
// When you release a new version: raise TVC_VERSION here, build, and put the same number in the
// two installer scripts (AppVersion=...) and in latest.json (installer\make-latest-json.ps1 does that).

#define TVC_VERSION "2.0.19"

// The address of the folder that holds latest.json and the installers (must be https and end with /).
// With GitHub Releases this is: https://github.com/OWNER/REPO/releases/latest/download/  (REPO must be public).
// You can also override it without rebuilding: client = "updateUrl" in %APPDATA%\CompetitiveVC\settings.ini,
// server = updateurl= under [server] in %APPDATA%\CompetitiveVCServer\server.ini.
#define TVC_DEFAULT_UPDATE_URL L"https://github.com/CasperFortnite/competetivevc-releases/releases/latest/download/"
