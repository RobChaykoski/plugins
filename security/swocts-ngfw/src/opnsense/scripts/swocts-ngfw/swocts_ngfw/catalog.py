"""Application/category catalog used by policy evaluation and compilation."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def default_catalog_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "apps.json"


def _norm(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _domain_matches(host: str, domain: str) -> bool:
    host, domain = _norm(host), _norm(domain)
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.categories: dict[str, dict] = dict(data.get("categories", {}))
        self.aliases: dict[str, str] = {
            _norm(k): _norm(v) for k, v in data.get("category_aliases", {}).items()
        }
        self.app_to_category: dict[str, str] = {}
        self.domain_to_app: dict[str, str] = {}
        self.domain_to_category: dict[str, str] = {}
        for cat, info in self.categories.items():
            cat = _norm(cat)
            for app in info.get("apps", []):
                self.app_to_category[_norm(app)] = cat
            for domain in info.get("domains", []):
                d = _norm(domain)
                self.domain_to_category[d] = cat
                app = None
                for candidate in info.get("apps", []):
                    c = _norm(candidate)
                    if d == c or d.startswith(c + ".") or ("." + c) in d:
                        app = c
                        break
                if app:
                    self.domain_to_app[d] = app
        for domain, app in (data.get("domain_apps") or {}).items():
            d = _norm(domain)
            if d in self.domain_to_category:
                self.domain_to_app[d] = _norm(app)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Catalog":
        path = Path(path) if path else default_catalog_path()
        with open(path, "r", encoding="utf-8") as fh:
            return cls(json.load(fh))

    def canonical_category(self, value: str) -> str:
        v = _norm(value)
        if not v:
            return ""
        if v in self.aliases:
            return self.aliases[v]
        if v in self.categories:
            return v
        # Try simple matching inside longer strings such as ET alert categories.
        for cat in self.categories:
            if cat.replace("-", " ") in v or cat in v:
                return cat
        for alias, cat in self.aliases.items():
            if alias and alias in v:
                return cat
        return v

    def classify(self, *, app: str = "", category: str = "", domain: str = "",
                 sni: str = "", http_host: str = "") -> tuple[str, str]:
        """Return (canonical_category, app). Empty values mean unknown."""
        cat = self.canonical_category(category)
        app_n = _norm(app)
        if app_n and app_n in self.app_to_category:
            if not cat:
                cat = self.app_to_category[app_n]
            return cat, app_n
        for host in (sni, http_host, domain):
            host_n = _norm(host)
            if not host_n:
                continue
            best = None
            for d, dcat in self.domain_to_category.items():
                if _domain_matches(host_n, d):
                    if best is None or len(d) > len(best[0]):
                        best = (d, dcat)
            if best:
                d, dcat = best
                if not cat:
                    cat = dcat
                return cat, app_n or self.domain_to_app.get(d, "")
        return cat or "uncategorized", app_n

    def domains_for_categories(self, categories: Iterable[str]) -> list[str]:
        result: set[str] = set()
        for c in categories:
            info = self.categories.get(self.canonical_category(c))
            if info:
                result.update(_norm(d) for d in info.get("domains", []) if d)
        return sorted(result)

    def domains_for_apps(self, apps: Iterable[str]) -> list[str]:
        result: set[str] = set()
        for a in apps:
            a = _norm(a)
            cat = self.app_to_category.get(a)
            if not cat:
                continue
            for d in self.categories.get(cat, {}).get("domains", []):
                dn = _norm(d)
                # Prefer domains attributable to the app; fall back to category.
                if a in dn:
                    result.add(dn)
            if not result:
                result.update(_norm(d) for d in self.categories.get(cat, {}).get("domains", []))
        return sorted(result)

    def domains_for_categories_and_apps(self, categories: Iterable[str], apps: Iterable[str]) -> list[str]:
        result = set(self.domains_for_categories(categories))
        for a in apps:
            a = _norm(a)
            found = False
            for d in self.domains_for_categories([self.app_to_category.get(a, "")]) if a in self.app_to_category else []:
                if a in d:
                    result.add(d)
                    found = True
            if not found and a in self.app_to_category:
                result.update(self.domains_for_categories([self.app_to_category[a]]))
        return sorted(result)

    def summary(self) -> dict:
        return {
            "version": self.data.get("version", 1),
            "categories": sorted(self.categories),
            "apps": sorted(self.app_to_category),
            "domains": sorted(self.domain_to_category),
        }
