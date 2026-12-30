# vahidng

Personal fork build (AGPL, personal use) of MSN-GUARD for وحید.

- Label: `vahidng`, icon option 2 (exact resize only, `tools/vahidng-icons.sh`).
- Selectable methods: WireGuard/WARP, MASQUE, WoW (WARP-on-WARP), Psiphon,
  Foxy, and پروکسی‌لند (ProxyLand v1.33) as a section inside the app.
- Removed from selection/UI: Tor and SHARD (enum, rail, mode screen, settings
  sections, MTU list, tile; their native binaries are dropped at build time).
  The 11 DNS-tunnel methods named in the README (StormDNS, MasterDNS,
  CottenDNS, Soar, Soar+SSH, DNSTT, DNSTT+SSH, VayDNS, VayDNS+SSH, NoizDNS,
  NoizDNS+SSH) and Lantern have no selectable implementation in this codebase
  (README only) — nothing to remove, and Lantern is NOT faked/added.
- Dead code honestly left in tree: Tor/SHARD/DNS-front Kotlin sources and
  assets remain (unreachable from UI; service branches on protocol strings
  the UI can no longer produce). Removing them wholesale is a later cleanup.
- Psiphon manual upstream proxy: Settings → PSIPHON → «پروکسی دستی سایفون»
  (HTTP/SOCKS5, host/port/optional auth, app-only storage, masked in UI/logs,
  off = direct; Psiphon-over-WARP chain takes precedence when armed).
- پروکسی‌لند: Xray configs/subscriptions, VPN/proxy modes, real ping, DFT,
  MTU, report and per-app exclusion carried over from v1.33 sources.
  One VPN engine at a time: each engine stops the other on start.
- Build: GitHub Actions, arm64 debug-signed, no AETHERY_*/relay secrets in
  this fork (relay HMAC empty in this build).
