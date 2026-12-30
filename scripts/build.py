#!/usr/bin/env python3
"""Validate the canonical catalog and render its Mihomo projection."""

import argparse
import fnmatch
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
ORDER = (
    "reject", "direct", "ai", "google", "youtube", "bilibili",
    "microsoft-proxy", "hk", "japan", "eu",
)
PROJECT_OUT = {"DOMAIN-WILDCARD", "URL-REGEX", "USER-AGENT"}
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
NETWORK_TYPES = {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}

# Representative upstream rules used only to test ordering against the local lists.
# These rules are fetched separately by consumers and never emitted by this script.
SKK_AI = (
    "DOMAIN,api.github.com",
    "DOMAIN,gspe1-ssl.ls.apple.com",
    "DOMAIN-SUFFIX,claude.ai",
    "DOMAIN-SUFFIX,chatgpt.com",
)
SKK_REJECT = ("DOMAIN-SUFFIX,beacon.qq.com", "DOMAIN,data.bilibili.com")

# Probe, Surge first match, Mihomo first match.
CASES = (
    ("registry.npmjs.org", "hk", "hk"),
    ("www.npmjs.org", "hk", "hk"),
    ("download.qt.io", "eu", "eu"),
    ("www.qt.io", "eu", "eu"),
    ("crates.io", None, None),
    ("static.crates.io", None, None),
    ("rubygems.org", None, None),
    ("registry.yarnpkg.com", None, None),
    ("deno.land", None, None),
    ("jsr.io", None, None),
    ("digicert.com", None, None),
    ("mirrors.aliyun.com", "direct", "direct"),
    ("registry.npmmirror.com", "direct", "direct"),
    ("goproxy.cn", "direct", "direct"),
    ("download.developer.apple.com", "direct", "direct"),
    ("valid.apple.com", "direct", "direct"),
    ("itunesconnect.apple.com", "direct", "direct"),
    ("downloaddispatch.itunes.apple.com", "direct", "direct"),
    ("iosapps.itunes.apple.com", "direct", "direct"),
    ("itunes.apple.com", "direct", "direct"),
    ("time.apple.com", "direct", "direct"),
    ("time.asia.apple.com", "direct", None),
    ("time-ios.apple.com", "direct", None),
    ("time1.apple.com", "direct", None),
    ("4-courier.push.apple.com", "direct", "direct"),
    ("25-courier2.push.apple.com", "direct", "direct"),
    ("init.push.apple.com", "direct", "direct"),
    ("apple.cn", "direct", "direct"),
    ("kt-prod.ess.apple.com", "direct", "direct"),
    ("gsp9-ssl.apple.com", "direct", "direct"),
    ("gsp10-ssl.apple.com", "direct", "direct"),
    ("mail.me.com", "hk", "hk"),
    ("developer.apple.com", "hk", "hk"),
    ("developerservices2.apple.com", "hk", "hk"),
    ("appstoreconnect.apple.com", "hk", "hk"),
    ("api.appstoreconnect.apple.com", "hk", "hk"),
    ("timestamp.apple.com", "hk", "hk"),
    ("idmsa.apple.com", "hk", "hk"),
    ("gsa.apple.com", "hk", "hk"),
    ("gsas.apple.com", "hk", "hk"),
    ("notary-submissions-prod.s3-accelerate.amazonaws.com", "hk", "hk"),
    ("contentdelivery01.itunes.apple.com", "hk", "hk"),
    ("contentdelivery02.itunes.apple.com", "hk", "hk"),
    ("p01-caldav.icloud.com", "direct", "direct"),
    ("global.quickconnect.cn", "direct", "direct"),
    ("api.vivoglobal.com", "direct", "direct"),
    ("dl.listdl.com", "direct", "direct"),
    ("api.github.com", "skk-ai", "skk-ai"),
    ("github.com", "hk", "hk"),
    ("copilot-proxy.githubusercontent.com", "ai", "ai"),
    ("copilot.microsoft.com", "ai", "ai"),
    ("api.githubcopilot.com", "ai", "ai"),
    ("copilot-telemetry-service.githubusercontent.com", "ai", "ai"),
    ("copilot-telemetry.githubusercontent.com", "ai", "ai"),
    ("copilot-workspace.githubnext.com", "ai", "ai"),
    ("copilotprodattachments.blob.core.windows.net", "ai", "ai"),
    ("production-copilot-host-westus.webpubsub.azure.com", "ai", "ai"),
    ("api.openai.com", "ai", "ai"),
    ("chatgpt.com", "skk-ai", "skk-ai"),
    ("claude.ai", "skk-ai", "skk-ai"),
    ("anthropic.team", "ai", "ai"),
    ("gspe1-ssl.ls.apple.com", "skk-ai", "skk-ai"),
    ("guzzoni.apple.com", "ai", "ai"),
    ("smoot.apple.com", "ai", "ai"),
    ("api2.smoot.apple.com", "ai", "ai"),
    ("guzzoni.smoot.apple.com", "ai", "ai"),
    ("graph.microsoft.com", "microsoft-proxy", "microsoft-proxy"),
    ("onedrive.live.com", "microsoft-proxy", "microsoft-proxy"),
    ("update.code.visualstudio.com", "microsoft-proxy", "microsoft-proxy"),
    ("login.live.com", "direct", "direct"),
    ("gemini.google.com", "google", "google"),
    ("aistudio.google.com", "google", "google"),
    ("accounts.google.com", "google", "google"),
    ("safebrowsing.googleapis-cn.com", "google", "google"),
    ("redirector.xn--ngstr-lra8j.com", "google", "google"),
    ("rr1.googlevideo.com", "youtube", "youtube"),
    ("172.110.32.1", "youtube", "youtube"),
    ("74.125.42.1", "google", "google"),
    ("securemetrics.apple.com", "reject", "reject"),
    ("iphonesubmissions.apple.com", "reject", "reject"),
    ("beacon.qq.com", "skk-reject", "skk-reject"),
    ("appcloud.zhihu.com", "reject", "reject"),
    ("crashlyticsreports-pa.googleapis.com", "reject", "reject"),
    ("google-analytics.com", "reject", "reject"),
    ("googleads.g.doubleclick.net", "reject", "reject"),
    ("app-ads-services.com", "reject", "reject"),
    ("app-measurement.com", "reject", "reject"),
    ("adservice.google.com", "reject", "reject"),
    ("ads.youtube.com", "reject", "reject"),
    ("www.googleadservices.com", "hk", "hk"),
    ("www.googletagmanager.com", "hk", "hk"),
    ("sf3-cdn-tos.pglstatp-toutiao.com", "reject", "reject"),
    ("api-access.pangolin-sdk-toutiao.com", "reject", "reject"),
    ("alog.umeng.com", "reject", "reject"),
    ("a.shuzilm.cn", "reject", "reject"),
    ("wztezj.cdn-settings.appsflyersdk.com", "reject", "reject"),
    ("udns.weixin.qq.com", "reject", "reject"),
    ("httpdns.meituan.com", "reject", "reject"),
    ("httpdnsvip.meituan.com", "reject", "reject"),
    ("103.37.155.60", "reject", "reject"),
    ("119.29.29.90", "reject", "reject"),
    ("180.76.76.112", "reject", "reject"),
    ("203.107.1.66", "reject", "reject"),
    ("https://api.zhihu.com/brand/question/123/card?foo=1", "reject", "direct"),
    ("https://api.zhihu.com/commercial_api/launch_v2?foo=1", "reject", "direct"),
    ("https://api.zhihu.com/commercial_api/real_time_launch_v2?foo=1", "reject", "direct"),
    ("https://www.zhihu.com/api/v4/brand/question/123/card?foo=1", "reject", "direct"),
    ("https://api.zhihu.com/questions/123", "direct", "direct"),
    ("www.bilibili.cn", "bilibili", "bilibili"),
    ("www.bilibili.tv", "bilibili", "bilibili"),
    ("i0.bilistatic.cn", "bilibili", "bilibili"),
    ("p-bstarstatic.akamaized.net", "bilibili", "bilibili"),
    ("data.bilibili.com", "skk-reject", "skk-reject"),
    ("stun1.chat.bilibili.com", "reject", "bilibili"),
    ("www.ana.co.jp", "japan", "japan"),
    ("www.example.org", None, None),
)


def parse_rule(line):
    kind, _, value = line.partition(",")
    if not value or value != value.strip():
        raise ValueError("missing payload or padding")
    if kind not in DOMAIN_TYPES | NETWORK_TYPES | PROJECT_OUT | {"PROCESS-NAME", "PROCESS-PATH"}:
        raise ValueError(f"unknown rule type {kind}")
    if kind in NETWORK_TYPES:
        value, comma, flags = value.partition(",")
        if comma and flags != "no-resolve":
            raise ValueError("expected no-resolve")
    elif kind != "URL-REGEX" and "," in value:
        raise ValueError("unexpected extra field")
    if kind in DOMAIN_TYPES:
        label = r"[a-z0-9*?-]+" if kind == "DOMAIN-WILDCARD" else r"[a-z0-9-]+"
        pattern = rf"{label}(?:\.{label})*"
        if kind == "DOMAIN-KEYWORD":
            pattern = r"[a-z0-9.-]+"
        if not re.fullmatch(pattern, value):
            raise ValueError("invalid domain payload")
    elif kind in {"IP-CIDR", "IP-CIDR6"}:
        net = ipaddress.ip_network(value)
        if "/" not in value or net.version != (4 if kind == "IP-CIDR" else 6):
            raise ValueError("wrong CIDR family or missing prefix length")
    elif kind == "GEOIP" and not re.fullmatch(r"[A-Z]{2}", value):
        raise ValueError("expected GEOIP country code")
    elif kind == "IP-ASN" and not (value.isascii() and value.isdigit() and 0 < int(value) <= 4294967295):
        raise ValueError("invalid ASN")
    elif kind == "URL-REGEX":
        value = re.compile(value)
    return kind, value


def matches(rule, host, url, ip):
    kind, value = rule
    if kind == "DOMAIN":
        return host == value
    if kind == "DOMAIN-SUFFIX":
        return host == value or host.endswith("." + value)
    if kind == "DOMAIN-KEYWORD":
        return value in host
    if kind == "DOMAIN-WILDCARD":
        return fnmatch.fnmatchcase(host, value)
    if kind in {"IP-CIDR", "IP-CIDR6"}:
        return ip is not None and ip in ipaddress.ip_network(value)
    if kind == "URL-REGEX":
        return url is not None and value.search(url) is not None
    return False


def test_precedence(surge, mihomo):
    for engine, catalog in (("surge", surge), ("mihomo", mihomo)):
        ordered = {
            "skk-reject": [parse_rule(line) for line in SKK_REJECT],
            **catalog,
        }
        order = [*ordered]
        order.insert(order.index("bilibili"), "skk-ai")
        ordered["skk-ai"] = [parse_rule(line) for line in SKK_AI]
        for probe, surge_expected, mihomo_expected in CASES:
            expected = surge_expected if engine == "surge" else mihomo_expected
            url = probe if "://" in probe else None
            host = urlsplit(url).hostname if url else probe
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                ip = None
            actual = next((
                name for name in order if any(matches(rule, host, url, ip) for rule in ordered[name])
            ), None)
            if actual != expected:
                raise ValueError(f"{engine} {probe}: expected {expected}, got {actual}")


# Explicit reject rules that intentionally override broader Google/YouTube suffixes.
REJECT_OVERRIDES = {
    ("DOMAIN-SUFFIX,crashlyticsreports-pa.googleapis.com", "DOMAIN-SUFFIX,googleapis.com"),
    ("DOMAIN-SUFFIX,adtrafficquality.google", "DOMAIN-SUFFIX,google"),
    ("DOMAIN-SUFFIX,ads.youtube.com", "DOMAIN-SUFFIX,youtube.com"),
    ("DOMAIN-SUFFIX,ads.youtube.com", "DOMAIN-KEYWORD,youtube"),
    ("DOMAIN-SUFFIX,adservice.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,analytics.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,analytics-alv.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,googleadapis.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN,gstaticadssl.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,mail-ads.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,mobileads.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN,pagead-googlehosted.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,pagead.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN-SUFFIX,partnerad.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN,ssl-google-analytics.l.google.com", "DOMAIN-SUFFIX,google.com"),
    ("DOMAIN,www-google-analytics.l.google.com", "DOMAIN-SUFFIX,google.com"),
}
DIRECT_OVERRIDES = {
    # Surge multi-label '*' in Apple service wildcards theoretically matches '*.smoot.apple.com'.
    *((f"DOMAIN-WILDCARD,{prefix}*.apple.com", "DOMAIN-SUFFIX,smoot.apple.com") for prefix in (
        "calendar", "cn-", "gdmf", "gs-loc", "ocsp", "pr-pod9-smp-device", "stocks-", "time-", "time.", "weather",
    )),
}


def wildcard_in_suffix(pattern, suffix):
    # Match the fixed end of the suffix against the glob, then let a subdomain
    # supply any prefix required by the glob. A wildcard can span labels.
    remaining = "." + suffix
    for char in reversed(pattern):
        if not remaining:
            return True
        if char == "*":
            return True
        if char != "?" and char != remaining[-1]:
            return False
        remaining = remaining[:-1]
    return remaining == "."


def overlaps(left, right):
    left_kind, left_value = left
    right_kind, right_value = right
    if left_kind in {"IP-CIDR", "IP-CIDR6"} and right_kind in {"IP-CIDR", "IP-CIDR6"}:
        return ipaddress.ip_network(left_value).overlaps(ipaddress.ip_network(right_value))
    if left_kind not in DOMAIN_TYPES or right_kind not in DOMAIN_TYPES:
        return left == right
    if left_kind == "DOMAIN":
        return matches(right, left_value, None, None)
    if right_kind == "DOMAIN":
        return matches(left, right_value, None, None)
    if left_kind == "DOMAIN-WILDCARD" and right_kind == "DOMAIN-SUFFIX":
        return wildcard_in_suffix(left_value, right_value)
    if right_kind == "DOMAIN-WILDCARD" and left_kind == "DOMAIN-SUFFIX":
        return wildcard_in_suffix(right_value, left_value)
    # For suffix and keyword rules, compare the configured suffixes as hostnames.
    return (
        left_kind == "DOMAIN-SUFFIX" and matches(right, left_value, None, None)
        or right_kind == "DOMAIN-SUFFIX" and matches(left, right_value, None, None)
        or left == right
    )


def check_conflicts(catalog):
    for early, later, exceptions in (
        ("reject", ("ai", "google", "youtube"), REJECT_OVERRIDES),
        ("direct", ORDER[2:], DIRECT_OVERRIDES),
    ):
        for name in later:
            for left, left_rule in catalog[early]:
                for right, right_rule in catalog[name]:
                    if (left, right) not in exceptions and overlaps(left_rule, right_rule):
                        raise ValueError(f"{early} {left} overlaps {name} {right}")


def build():
    sources = {path.stem: path for path in (ROOT / "ruleset").glob("*.list")}
    if set(sources) != set(ORDER):
        raise ValueError("ruleset files must match the declared precedence order")
    seen = {}
    catalog = {}
    projection = {}
    generated = {}
    for name in ORDER:
        path = sources[name]
        catalog[name] = []
        projection[name] = []
        projected = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            location = f"ruleset/{path.name}:{number}"
            if line in seen:
                raise ValueError(f"{location}: duplicate of {seen[line]}: {line}")
            seen[line] = location
            try:
                kind, value = rule = parse_rule(line)
            except (ValueError, re.error) as error:
                raise ValueError(f"{location}: {error}: {line}") from error
            catalog[name].append((line, rule))
            if kind in PROJECT_OUT:
                continue
            if kind == "PROCESS-NAME" and value.startswith("/"):
                line = f"PROCESS-PATH,{value}"
            projected.append(line)
            projection[name].append(parse_rule(line))
        if not projected:
            raise ValueError(f"{path.name}: empty Mihomo projection")
        generated[ROOT / "mihomo" / path.name] = ("\n".join(projected) + "\n").encode()

    check_conflicts(catalog)
    test_precedence({name: [rule for _, rule in rows] for name, rows in catalog.items()}, projection)
    return generated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify committed outputs")
    args = parser.parse_args()
    try:
        generated = build()
        obsolete = set((ROOT / "mihomo").glob("*.list")) - generated.keys()
        if args.check:
            stale = obsolete | {
                path for path, data in generated.items()
                if not path.is_file() or path.read_bytes() != data
            }
            if stale:
                names = ", ".join(str(path.relative_to(ROOT)) for path in sorted(stale))
                raise ValueError(f"stale generated files: {names}")
        else:
            for path, data in generated.items():
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(data)
            for path in obsolete:
                path.unlink()
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Validated {len(ORDER)} lists and {len(CASES)} first-match cases in both formats.")


if __name__ == "__main__":
    main()
