"""DNS / domain reputation scoring from free open-source domain feeds."""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")


def normalize_domain(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    else:
        text = text.split("/", 1)[0].split(":", 1)[0]
    return text.strip().rstrip(".")


def load_domain_list(path: str | Path) -> list[str]:
    """Load hosts-file, plain-domain or RPZ-style domain lists."""
    domains: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith(("#", ";", "!")):
                continue
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            candidate = ""
            if len(parts) >= 2 and re.fullmatch(r"0\.0\.0\.0|127\.0\.0\.1|::|::1", parts[0]):
                candidate = parts[1]
            elif line.lower().startswith("cname ."):
                candidate = parts[0]
            else:
                candidate = parts[0]
            d = normalize_domain(candidate)
            if d and DOMAIN_RE.match(d) and not _is_ip(d):
                domains.append(d)
    return sorted(set(domains))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def domain_matches(host: str, candidate: str) -> bool:
    host, candidate = normalize_domain(host), normalize_domain(candidate)
    if not host or not candidate:
        return False
    return host == candidate or host.endswith("." + candidate)


@dataclass
class Feed:
    name: str
    weight: int
    category: str
    domains: frozenset[str]


def load_feed(name: str, path: str | Path, weight: int = 70, category: str = "threat-intel") -> Feed:
    return Feed(name=name, weight=int(weight), category=category, domains=frozenset(load_domain_list(path)))


class ReputationEngine:
    def __init__(self, feeds: Iterable[Feed] = (), allowlist: Iterable[str] = (), allow_threshold: int = 70,
                 suspicious_threshold: int = 30):
        self.feeds = list(feeds)
        self.allowlist = frozenset(normalize_domain(a) for a in allowlist if normalize_domain(a))
        self.malicious_threshold = int(allow_threshold)
        self.suspicious_threshold = int(suspicious_threshold)

    def check(self, value: str) -> dict:
        domain = normalize_domain(value)
        if not domain or _is_ip(domain) or not DOMAIN_RE.match(domain):
            return {"domain": domain, "status": "unknown", "score": 0, "category": "",
                    "matches": [], "reason": "not-a-valid-domain"}
        if any(domain_matches(domain, allowed) for allowed in self.allowlist):
            return {"domain": domain, "status": "allowlisted", "score": 0, "category": "allowlist",
                    "matches": [], "reason": "explicit-allowlist"}
        matches = []
        score = 0
        categories: list[str] = []
        for feed in self.feeds:
            matched = [d for d in feed.domains if domain_matches(domain, d)]
            if matched:
                longest = max(matched, key=len)
                matches.append({"feed": feed.name, "category": feed.category, "weight": feed.weight,
                                "matched_domain": longest})
                score = min(100, score + feed.weight)
                if feed.category and feed.category not in categories:
                    categories.append(feed.category)
        if score >= self.malicious_threshold:
            status = "malicious"
        elif score >= self.suspicious_threshold:
            status = "suspicious"
        else:
            status = "clean"
        return {
            "domain": domain,
            "status": status,
            "score": score,
            "category": categories[0] if categories else "",
            "categories": categories,
            "matches": matches,
            "reason": "feed-match" if matches else "no-feed-match",
        }

    def check_many(self, values: Iterable[str]) -> list[dict]:
        return [self.check(v) for v in values]

    def blocklist(self, statuses: tuple[str, ...] = ("malicious",)) -> list[str]:
        out = set()
        for feed in self.feeds:
            out.update(feed.domains)
        blocked = []
        for domain in sorted(out):
            result = self.check(domain)
            if result["status"] in statuses:
                blocked.append(domain)
        return blocked
