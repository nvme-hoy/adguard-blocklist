#!/usr/bin/env python3
"""Compile Neftali's AdGuard blocklists into one deduplicated list.

Downloads each source list, extracts blocked domains (hosts format and
||domain^ adblock syntax) plus @@ exception rules, removes duplicates
and subdomains already covered by a blocked parent domain, and writes
a single AdGuard-format list.

Run on a schedule (e.g. weekly cron) and serve the output file over
HTTP so AdGuard Home can subscribe to it as one custom list.
"""
import re
import sys
import urllib.request
from datetime import date

SOURCES = {
    "AdGuard DNS filter": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
    "AdAway Default Blocklist": "https://adaway.org/hosts.txt",
    "1Hosts (Lite)": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_24.txt",
    "Peter Lowe's Blocklist": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt",
    "Steven Black's List": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_33.txt",
    "OISD Blocklist Small": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_5.txt",
    "HaGeZi's Normal Blocklist": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_34.txt",
    "Dandelion Sprout's Game Console Adblock List": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_6.txt",
    "Dandelion Sprout's Anti-Malware List": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt",
    "Malicious URL Blocklist (URLHaus)": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt",
    "Phishing URL Blocklist (PhishTank and OpenPhish)": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt",
    "Scam Blocklist by DurableNapkin": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_10.txt",
    "ShadowWhisperer's Malware List": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_42.txt",
    "The Big List of Hacked Malware Web Sites": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt",
    "uBlock filters - Badware risks": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_50.txt",
    "AdGuard DNS Popup Hosts filter": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_59.txt",
    "NoCoin Filter List": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_8.txt",
    "Spam404": "https://raw.githubusercontent.com/Spam404/lists/master/main-blacklist.txt",
    "Stalkerware Indicators": "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts",
    "Frogeye First-Party Trackers": "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt",
}

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_*-]+\.)+[a-z]{2,}$")
HOSTS_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)")
ADBLOCK_RE = re.compile(r"^(@@)?\|\|([a-z0-9_.*-]+)\^")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "blocklist-compiler/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def parse(text, blocked, exceptions, stats):
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith(("!", "#", "[")):
            continue
        m = ADBLOCK_RE.match(line)
        if m:
            domain = m.group(2).strip(".")
            if DOMAIN_RE.match(domain):
                (exceptions if m.group(1) else blocked).add(domain)
            else:
                stats["skipped"] += 1
            continue
        m = HOSTS_RE.match(line)
        if m:
            domain = m.group(1).strip(".")
            if DOMAIN_RE.match(domain) and domain not in ("localhost",):
                blocked.add(domain)
            continue
        if DOMAIN_RE.match(line):
            blocked.add(line)
            continue
        stats["skipped"] += 1


def drop_covered_subdomains(domains):
    """||example.com^ already blocks sub.example.com, so drop the latter."""
    kept = set()
    for d in sorted(domains, key=lambda x: x.count(".")):
        parts = d.split(".")
        if any(".".join(parts[i:]) in kept for i in range(1, len(parts) - 1)):
            continue
        kept.add(d)
    return kept


def main(out_path):
    blocked, exceptions = set(), set()
    stats = {"skipped": 0}
    for name, url in SOURCES.items():
        before = len(blocked)
        try:
            parse(fetch(url), blocked, exceptions, stats)
        except Exception as e:
            print(f"WARNING: {name} failed: {e}", file=sys.stderr)
            continue
        print(f"{name}: +{len(blocked) - before} new domains")
    raw_unique = len(blocked)
    blocked = drop_covered_subdomains(blocked)
    # Exceptions for domains not blocked (or covered by a parent) still
    # matter, keep them all; drop exact duplicates only.
    with open(out_path, "w") as f:
        f.write("! Title: Neftali's Compiled Blocklist\n")
        f.write(f"! Compiled: {date.today().isoformat()} from {len(SOURCES)} source lists\n")
        f.write(f"! Rules: {len(blocked)} blocked domains, {len(exceptions)} exceptions\n")
        f.write("! Deduplicated; subdomains covered by a blocked parent removed.\n")
        for d in sorted(blocked):
            f.write(f"||{d}^\n")
        for d in sorted(exceptions):
            f.write(f"@@||{d}^\n")
    print(f"unique domains: {raw_unique}, after subdomain dedupe: {len(blocked)}")
    print(f"exceptions: {len(exceptions)}, unparsed lines skipped: {stats['skipped']}")
    print(f"written: {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "compiled-blocklist.txt")
