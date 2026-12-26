# Curated proxy rules

This catalog adds service routing and explicit overrides to Sukka's
daily-maintained rules. Use the live SKK lists for LAN, lightweight
reject, AI, Apple Intelligence, Telegram, regional streaming, global,
Apple and Microsoft CDNs, domestic domains, and Chinese IPv4 and IPv6.
The custom lists are available from the repository's `refs/heads/main`
branch. [SKK rules](https://ruleset.skk.moe/)

## First-match order

| Order | Rules | Policy intent |
| --- | --- | --- |
| 1 | `reject`, SKK `reject-drop` and `reject-no-drop` | Block telemetry and keep the appropriate reject action. |
| 2 | `direct` | Explicit direct exceptions, including iCloud, Apple static CDNs and domestic package mirrors. |
| 3 | Consumer QUIC rejection | Apply after the explicit direct whitelist. |
| 4 | `ai`, `google`, `youtube`, SKK `ai` and `apple_intelligence` | Use the AI policy. SKK AI owns `api.github.com`, with the HK GitHub suffix as the fallback for other GitHub traffic. |
| 5 | `bilibili` | Use BILI with selectable DIRECT and HK. Covers mainland, international, and CDN endpoints. |
| 6 | `microsoft-proxy`, `hk`, `japan`, `eu` | Route the three Microsoft proxy exceptions before the standard Microsoft CDN rules. Apply region overrides before the SKK defaults. |

Apple developer, signing, authentication, timestamp and notary control
endpoints route through `hk`, while Apple static CDNs and domestic
package mirrors stay `direct`. The reject list's Crashlytics endpoint
takes priority over the Google API suffix. Google Safe Browsing China
and Google Play connectivity checks use AI through the Google list.
The local AI lists retain the explicit OpenAI suffix alongside SKK's
broader keyword.

## Build and use

Edit the UTF-8 Surge sources in `ruleset/`, with one rule per line and
optional `#` comments. Run `python3 scripts/build.py` and commit the
generated `mihomo/` lists with the sources. CI runs
`python3 scripts/build.py --check` for PRs and pushes to `main`. It
checks syntax, duplicates, conflicting host and CIDR assignments,
first-match cases, and projection freshness.

| Engine | Native format |
| --- | --- |
| Surge | `ruleset/*.list` via `RULE-SET`. Includes URL, user-agent and wildcard predicates. |
| Mihomo | `mihomo/*.list` via `behavior: classical` and `format: text`. Converts absolute process names to `PROCESS-PATH` and omits `USER-AGENT`, `URL-REGEX`, and `DOMAIN-WILDCARD`. |

The four Zhihu URL rules keep their path scope in Surge. Mihomo omits
them and retains the separate host-based telemetry rejection rules.
