"""Mass harvesting and deduplication of foreign and infrastructure SNI candidates."""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import ipaddress
import json
import re
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

# Ensure parent project is importable if needed
_THIS_DIR = Path(__file__).resolve().parent
_DEFAULT_CACHE_DIR = _THIS_DIR / "cache"

EXCLUDED_SUFFIXES: Tuple[str, ...] = (
    ".ru",
    ".su",
    ".рф",
    ".xn--p1ai",
    ".by",
    ".xn--90ais",
    ".cn",
    ".xn--fiqs8s",
    ".xn--fiqz9s",
    ".ir",
    ".xn--mgba3a4f16a",
    ".kp",
    ".local",
    ".localhost",
    ".localdomain",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".arpa",
    ".invalid",
    ".example",
    ".test",
    ".onion",
    ".i2p",
    ".intranet",
    ".private",
    ".localnet",
    ".dlink",
    ".fritz.box",
    ".box",
)

PRIORITY_CCTLDS: Tuple[str, ...] = (
    "de", "nl", "fi", "se", "no", "dk", "fr", "ch", "at", "uk",
    "us", "ca", "jp", "kr", "sg", "au", "nz", "pl", "cz", "es",
    "it", "be", "ie", "pt", "br", "hk", "tw", "in", "il", "ae",
    "tr", "lv", "lt", "ee", "ro", "bg", "hu", "sk", "gr", "mx",
    "eu", "lu", "is", "ua", "kz", "ge", "am",
)

TECH_GTLDS: Tuple[str, ...] = (
    "io", "dev", "cloud", "app", "ai", "tv", "gg", "me", "org", "net",
)

STANDARD_SUBDOMAINS: Tuple[str, ...] = (
    "",
    "www",
    "cdn",
    "dl",
    "update",
    "api",
    "static",
    "assets",
    "auth",
    "cloud",
    "store",
    "edge",
)

# Comprehensive seed domains across all 7 required categories
CATEGORY_SEEDS: Dict[str, List[str]] = {
    "os_updates": [
        "microsoft.com", "windowsupdate.com", "live.com", "office.com", "msn.com",
        "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
        "ubuntu.com", "canonical.com", "launchpad.net", "snapcraft.io",
        "debian.org", "archlinux.org", "pkgbuild.com", "fedoraproject.org",
        "getfedora.org", "mozilla.org", "mozilla.net", "firefox.com",
        "jetbrains.com", "kernel.org", "linuxmint.com", "opensuse.org",
        "gentoo.org", "alpinelinux.org", "freebsd.org", "rockylinux.org",
        "almalinux.org", "nixos.org", "videolan.org", "gnome.org", "kde.org",
    ],
    "cloud_infra": [
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
        "amazon.com", "amazonaws.com", "cloudfront.net", "awsstatic.com",
        "azure.com", "azureedge.net", "cloudflare.com", "cloudflareinsights.com",
        "digitalocean.com", "hetzner.com", "hetzner.de", "your-server.de",
        "ovhcloud.com", "ovh.com", "ovh.net", "soyoustart.com", "linode.com", "akamai.com",
        "akamaized.net", "fastly.com", "fastly.net", "oracle.com", "ibm.com",
        "salesforce.com", "vultr.com", "choopa.com", "scaleway.com", "online.net",
        "contabo.com", "leaseweb.com", "upcloud.com", "hostinger.com", "bunny.net",
        "jsdelivr.net", "unpkg.com", "gcore.com", "ionos.com", "ionos.de", "strato.de",
        "ripe.net", "arin.net", "apnic.net", "iana.org", "icann.org", "letsencrypt.org",
    ],
    "hardware_chips": [
        "nvidia.com", "geforce.com", "amd.com", "intel.com", "qualcomm.com",
        "samsung.com", "asus.com", "lenovo.com", "dell.com", "hp.com", "hpe.com",
        "cisco.com", "logitech.com", "logi.com", "razer.com", "msi.com",
        "gigabyte.com", "asrock.com", "corsair.com", "seagate.com",
        "westerndigital.com", "kingston.com", "micron.com", "crucial.com",
        "arm.com", "broadcom.com", "tsmc.com", "mediatek.com", "realtek.com",
        "synology.com", "qnap.com", "ui.com", "mikrotik.com", "tp-link.com",
    ],
    "dev_devops": [
        "github.com", "githubusercontent.com", "githubassets.com", "github.io",
        "gitlab.com", "docker.com", "docker.io", "npmjs.com", "npmjs.org",
        "pypi.org", "pythonhosted.org", "python.org", "stackoverflow.com",
        "stackexchange.com", "atlassian.com", "bitbucket.org", "hashicorp.com",
        "terraform.io", "grafana.com", "sentry.io", "golang.org", "go.dev",
        "rust-lang.org", "crates.io", "rubygems.org", "packagist.org",
        "maven.org", "apache.org", "nginx.org", "kubernetes.io", "cncf.io",
        "redhat.com", "quay.io", "codeberg.org", "sourceforge.net",
        "vercel.com", "netlify.com", "heroku.com", "fly.io", "supabase.com",
        "datadoghq.com", "elastic.co", "mongodb.com", "postgresql.org",
        "redis.io", "sqlite.org", "nodejs.org", "yarnpkg.com", "anaconda.com",
        "huggingface.co", "openai.com", "anthropic.com", "postman.com",
    ],
    "gaming": [
        "steampowered.com", "steamcommunity.com", "steamstatic.com",
        "epicgames.com", "unrealengine.com", "ea.com", "origin.com",
        "ubisoft.com", "riotgames.com", "leagueoflegends.com", "valorant.com",
        "blizzard.com", "battle.net", "playstation.com", "xbox.com",
        "nintendo.com", "nintendo.co.jp", "discord.com", "discordapp.com",
        "twitch.tv", "curseforge.com", "nexusmods.com", "roblox.com",
        "minecraft.net", "gog.com", "humblebundle.com", "itch.io", "unity.com",
        "rockstargames.com", "bethesda.net", "wargaming.net", "chess.com",
        "lichess.org",
    ],
    "media_news": [
        "yahoo.com", "bing.com", "wikipedia.org", "wikimedia.org",
        "wikidata.org", "reddit.com", "redditstatic.com", "spotify.com",
        "scdn.co", "netflix.com", "nflximg.net", "imdb.com", "bbc.com",
        "bbc.co.uk", "cnn.com", "nytimes.com", "reuters.com", "bloomberg.com",
        "forbes.com", "theverge.com", "wired.com", "theguardian.com",
        "washingtonpost.com", "wsj.com", "ft.com", "economist.com",
        "apnews.com", "aljazeera.com", "dw.com", "france24.com", "spiegel.de",
        "zeit.de", "lemonde.fr", "nhk.or.jp", "medium.com", "substack.com",
        "vimeo.com", "dailymotion.com", "soundcloud.com", "deezer.com",
        "bandcamp.com", "archive.org", "quora.com", "pinterest.com",
        "fandom.com", "arstechnica.com", "techcrunch.com",
    ],
    "ecommerce_fintech_saas": [
        "ebay.com", "booking.com", "airbnb.com", "paypal.com", "paypalobjects.com",
        "stripe.com", "shopify.com", "shopifycdn.com", "adobe.com", "adobelogin.com",
        "zoom.us", "dropbox.com", "dropboxstatic.com", "notion.so", "figma.com",
        "slack.com", "canva.com", "miro.com", "trello.com", "asana.com",
        "linear.app", "airtable.com", "hubspot.com", "zendesk.com",
        "twilio.com", "docusign.com", "box.com", "1password.com",
        "bitwarden.com", "proton.me", "wise.com", "revolut.com", "coinbase.com",
        "kraken.com", "visa.com", "mastercard.com", "etsy.com", "walmart.com",
        "ikea.com", "zalando.de", "otto.de", "bol.com", "rakuten.co.jp",
        "expedia.com", "tripadvisor.com", "uber.com",
    ],
}

EXTRA_CATEGORY_SUBDOMAINS: Dict[str, List[str]] = {
    "os_updates": [
        "archive.ubuntu.com", "security.ubuntu.com", "releases.ubuntu.com",
        "changelogs.ubuntu.com", "deb.debian.org", "security.debian.org",
        "cdimage.debian.org", "ftp.debian.org", "geo.mirror.pkgbuild.com",
        "mirrors.fedoraproject.org", "addons.mozilla.org", "download.mozilla.org",
        "swdist.apple.com", "swcdn.apple.com", "updates.cdn-apple.com",
        "gateway.icloud.com", "download.jetbrains.com", "plugins.jetbrains.com",
        "update.microsoft.com", "download.microsoft.com",
    ],
    "cloud_infra": [
        "fonts.googleapis.com", "ajax.googleapis.com", "storage.googleapis.com",
        "aws.amazon.com", "s3.amazonaws.com", "azure.microsoft.com",
        "portal.azure.com", "cdnjs.cloudflare.com", "developers.cloudflare.com",
        "mirror.hetzner.de", "konsoleh.your-server.de", "mirror.ovh.net",
        "mirror.leaseweb.com", "cdn.jsdelivr.net", "cloud.digitalocean.com",
        "community.digitalocean.com", "my.contabo.com", "cdn.hostinger.com",
    ],
    "hardware_chips": [
        "developer.nvidia.com", "download.nvidia.com", "drivers.amd.com",
        "downloadcenter.intel.com", "ark.intel.com", "developer.qualcomm.com",
        "semiconductor.samsung.com", "dlcdnets.asus.com", "pcsupport.lenovo.com",
        "download.lenovo.com", "dl.dell.com", "support.hp.com",
    ],
    "dev_devops": [
        "gist.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
        "about.gitlab.com", "registry.gitlab.com", "hub.docker.com",
        "registry-1.docker.io", "registry.npmjs.org", "files.pythonhosted.org",
        "releases.hashicorp.com", "news.ycombinator.com",
    ],
    "gaming": [
        "help.steampowered.com", "store.epicgames.com", "cdn.discordapp.com",
    ],
    "media_news": [
        "en.wikipedia.org", "de.wikipedia.org", "fr.wikipedia.org",
        "ja.wikipedia.org", "upload.wikimedia.org", "open.spotify.com",
    ],
    "ecommerce_fintech_saas": [
        "js.stripe.com", "checkout.stripe.com", "creativecloud.adobe.com",
    ],
}

V2FLY_CATEGORY_MAP: Dict[str, str] = {
    "microsoft": "os_updates",
    "apple": "os_updates",
    "mozilla": "os_updates",
    "debian": "os_updates",
    "ubuntu": "os_updates",
    "canonical": "os_updates",
    "archlinux": "os_updates",
    "jetbrains": "os_updates",
    "google": "cloud_infra",
    "cloudflare": "cloud_infra",
    "amazon": "cloud_infra",
    "oracle": "cloud_infra",
    "ibm": "cloud_infra",
    "digitalocean": "cloud_infra",
    "hetzner": "cloud_infra",
    "vultr": "cloud_infra",
    "fastly": "cloud_infra",
    "akamai": "cloud_infra",
    "nvidia": "hardware_chips",
    "amd": "hardware_chips",
    "intel": "hardware_chips",
    "samsung": "hardware_chips",
    "github": "dev_devops",
    "docker": "dev_devops",
    "atlassian": "dev_devops",
    "hashicorp": "dev_devops",
    "steam": "gaming",
    "discord": "gaming",
    "twitch": "gaming",
    "epicgames": "gaming",
    "blizzard": "gaming",
    "riot": "gaming",
    "spotify": "media_news",
    "netflix": "media_news",
    "wikimedia": "media_news",
    "reddit": "media_news",
    "bbc": "media_news",
    "paypal": "ecommerce_fintech_saas",
    "stripe": "ecommerce_fintech_saas",
    "adobe": "ecommerce_fintech_saas",
    "shopify": "ecommerce_fintech_saas",
    "dropbox": "ecommerce_fintech_saas",
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_JUNK_RE = re.compile(r"^(?:[0-9a-f]{20,}|[0-9-]+)$")


def normalize_domain(raw: str) -> Optional[str]:
    """Validate and normalize a domain or URL origin to a clean ASCII hostname."""
    if not raw:
        return None
    s = raw.strip().lower()
    if not s or s.startswith("#") or s.startswith("//"):
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if ":" in s:
        # Reject IPv6 brackets or strip port
        if s.startswith("["):
            return None
        host, _, port = s.rpartition(":")
        if port.isdigit():
            s = host
        else:
            return None
    s = s.lstrip("*.").rstrip(".")
    if not s or len(s) > 253 or "." not in s:
        return None
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode("ascii").lower()
    except Exception:
        return None
    if len(s) > 253 or "." not in s:
        return None
    if any(s == suf.lstrip(".") or s.endswith(suf) for suf in EXCLUDED_SUFFIXES):
        return None
    labels = s.split(".")
    if len(labels) < 2:
        return None
    if labels[-1].isdigit() or len(labels[-1]) < 2:
        return None
    for lbl in labels:
        if not _LABEL_RE.match(lbl):
            return None
    if "localhost" in labels or _HEX_JUNK_RE.match(labels[0]):
        return None
    # Filter obvious zero-spam domains like 0-0-0-0-...
    if labels[0].startswith("0-0-0") or labels[0].count("-") >= 6:
        return None
    return s


def get_tld(domain: str) -> str:
    return domain.rsplit(".", 1)[-1]


def infer_category(domain: str, seed_map: Dict[str, str]) -> str:
    """Assign semantic category via root-domain lookup or domain label heuristics."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i:])
        if suffix in seed_map:
            return seed_map[suffix]

    tld = parts[-1]
    if tld == "edu" or ".edu." in domain or ".ac." in domain or "univ" in domain or domain.startswith("uni-"):
        return "education_research"
    if tld == "gov" or ".gov." in domain or ".gob." in domain or ".gouv." in domain:
        return "government_public"

    d = domain
    if any(k in d for k in ("ubuntu", "debian", "archlinux", "fedora", "opensuse", "gentoo", "linux", "kernel", "mozilla", "firefox", "apple", "icloud", "microsoft", "windows", "jetbrains", "pkg", "mirror", "distro", "repo", "update")):
        return "os_updates"
    if any(k in d for k in ("cloud", "cdn", "host", "server", "vps", "datacenter", "colo", "edge", "dns", "akamai", "fastly", "hetzner", "ovh", "linode", "vultr", "aws", "azure", "netdna", "bunny")):
        return "cloud_infra"
    if any(k in d for k in ("nvidia", "amd", "intel", "samsung", "asus", "lenovo", "dell", "cisco", "razer", "logitech", "gigabyte", "synology", "mikrotik", "hardware", "semiconductor")):
        return "hardware_chips"
    if tld in ("dev", "io") or any(k in d for k in ("git", "docker", "npm", "pypi", "dev", "code", "api.", "ci.", "kube", "k8s", "python", "golang", "rust", "java", "terraform", "grafana", "sentry", "stack", "sql", "mongo", "redis")):
        return "dev_devops"
    if tld == "gg" or any(k in d for k in ("steam", "game", "gaming", "play", "esport", "xbox", "playstation", "nintendo", "twitch", "discord", "blizzard", "riot", "ubisoft", "roblox", "minecraft", "chess")):
        return "gaming"
    if tld == "tv" or any(k in d for k in ("news", "times", "post", "journal", "press", "media", "radio", "wiki", "blog", "magazine", "tv.", "stream", "music", "podcast", "spotify", "netflix", "imdb", "bbc", "cnn", "reuters", "guardian")):
        return "media_news"
    if any(k in d for k in ("shop", "store", "buy", "pay", "bank", "fin", "wallet", "crypto", "coin", "saas", "crm", "erp", "mail", "hotel", "travel", "book", "flight", "market", "trade", "commerce", "stripe", "paypal", "shopify")):
        return "ecommerce_fintech_saas"
    if tld in PRIORITY_CCTLDS:
        return f"regional_{tld}"
    return "general_web"


def download_cached(
    name: str,
    urls: List[str],
    cache_dir: Path,
    refresh: bool = False,
    timeout: int = 30,
) -> Optional[Path]:
    """Download URL to cache_dir/name with fallback list."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / name
    if target.exists() and target.stat().st_size > 0 and not refresh:
        return target

    for url in urls:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; RealitySNIHarvester/1.0)"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if data:
                target.write_bytes(data)
                return target
        except Exception as exc:
            print(f"[harvester] warn: failed {url}: {exc}", file=sys.stderr)
    return target if target.exists() and target.stat().st_size > 0 else None


def _iter_zip_lines(path: Path) -> Iterable[str]:
    with zipfile.ZipFile(path, "r") as zf:
        first = zf.namelist()[0]
        with zf.open(first, "r") as f:
            wrapper = io.TextIOWrapper(f, encoding="utf-8", errors="replace")
            for line in wrapper:
                yield line


def _stratified_collect(
    domains_iter: Iterable[str],
    top_n: int,
    per_cctld: int,
    tech_gtld_cap: int,
    subdomain_cap: int,
    seen_all: Set[str],
) -> List[str]:
    """Take top_n overall plus stratified ccTLD, tech-gTLD, and subdomain samples."""
    picked: List[str] = []
    cctld_counts: Counter[str] = Counter()
    tech_count = 0
    sub_count = 0
    priority_set = set(PRIORITY_CCTLDS)
    tech_set = set(TECH_GTLDS)

    for idx, raw in enumerate(domains_iter):
        dom = normalize_domain(raw)
        if not dom:
            continue
        tld = get_tld(dom)
        labels = dom.split(".")
        take = False

        if idx < top_n:
            take = True
        elif tld in priority_set and cctld_counts[tld] < per_cctld:
            cctld_counts[tld] += 1
            take = True
        elif tld in tech_set and tech_count < tech_gtld_cap:
            tech_count += 1
            take = True
        elif len(labels) >= 3 and idx < 120_000 and sub_count < subdomain_cap:
            sub_count += 1
            take = True

        if take and dom not in seen_all:
            seen_all.add(dom)
            picked.append(dom)
    return picked


def harvest_all(
    cache_dir: Path = _DEFAULT_CACHE_DIR,
    refresh: bool = False,
    target_limit: int = 48_000,
) -> Tuple[List[Dict[str, object]], Dict[str, int]]:
    """Harvest candidates from global rankings, HSTS lists, community lists, and category seeds."""
    domain_sources: Dict[str, Set[str]] = defaultdict(set)
    domain_rank: Dict[str, int] = {}
    seed_cat_map: Dict[str, str] = {}
    source_counts: Counter[str] = Counter()

    def add_domain(
        raw: str,
        source: str,
        explicit_cat: Optional[str] = None,
        rank_hint: int = 100_000,
    ) -> Optional[str]:
        dom = normalize_domain(raw)
        if not dom:
            return None
        if source not in domain_sources[dom]:
            source_counts[source] += 1
        domain_sources[dom].add(source)
        if dom not in domain_rank or rank_hint < domain_rank[dom]:
            domain_rank[dom] = rank_hint
        if explicit_cat and dom not in seed_cat_map:
            seed_cat_map[dom] = explicit_cat
        return dom

    # 1. Curated Category Seeds + Subdomain Expansion (highest priority)
    for cat, roots in CATEGORY_SEEDS.items():
        for root in roots:
            norm_root = normalize_domain(root)
            if norm_root:
                seed_cat_map[norm_root] = cat
            for sub in STANDARD_SUBDOMAINS:
                candidate = f"{sub}.{root}" if sub else root
                add_domain(candidate, "category_seeds", cat, rank_hint=0 if not sub else 5)
        for extra in EXTRA_CATEGORY_SUBDOMAINS.get(cat, []):
            add_domain(extra, "category_seeds", cat, rank_hint=1)

    # 2. Community Reality SNI lists on GitHub + v2fly category domains
    community_specs = [
        ("community_zsigoio", ["https://raw.githubusercontent.com/zsigoio/WHERE-IS-SNI/main/domains.txt"]),
        ("community_opendns", ["https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt"]),
    ]
    for src_name, urls in community_specs:
        p = download_cached(f"{src_name}.txt", urls, cache_dir, refresh=refresh)
        if p:
            for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines()):
                if src_name == "community_opendns" and i >= 4000:
                    break
                add_domain(line.strip(), src_name, rank_hint=50 + i)

    p_h3 = download_cached(
        "community_h3_reality.json",
        ["https://raw.githubusercontent.com/lipeiying032/h3-reality-sni/main/snis.json"],
        cache_dir,
        refresh=refresh,
    )
    if p_h3:
        try:
            items = json.loads(p_h3.read_text(encoding="utf-8", errors="replace"))
            for item in items:
                if isinstance(item, str):
                    add_domain(item, "community_h3_reality", rank_hint=20)
        except Exception as exc:
            print(f"[harvester] warn: h3-reality parse error: {exc}", file=sys.stderr)

    # v2fly curated company lists (great real-world subdomains for Microsoft, Apple, Steam, etc.)
    for vname, vcat in V2FLY_CATEGORY_MAP.items():
        vp = download_cached(
            f"v2fly_{vname}.txt",
            [f"https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{vname}"],
            cache_dir,
            refresh=refresh,
            timeout=12,
        )
        if not vp:
            continue
        added_from_file = 0
        for line in vp.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("include:", "regexp:")):
                continue
            token = line.split()[0]
            if token.startswith("full:"):
                token = token[5:]
            elif token.startswith("domain:"):
                token = token[7:]
            elif ":" in token:
                continue
            if add_domain(token, f"v2fly_{vname}", vcat, rank_hint=10):
                added_from_file += 1
            if added_from_file >= 120:
                break

    # 3. Tranco Top 1M
    p_tranco = download_cached(
        "tranco.zip",
        [
            "https://raw.githubusercontent.com/adysec/top_1m_domains/main/tranco.zip",
            "https://tranco-list.eu/top-1m.csv.zip",
        ],
        cache_dir,
        refresh=refresh,
    )
    seen_tranco: Set[str] = set()
    if p_tranco:
        def tranco_iter():
            for line in _iter_zip_lines(p_tranco):
                if "," in line:
                    yield line.split(",", 1)[1]

        tranco_picked = _stratified_collect(
            tranco_iter(),
            top_n=12_000,
            per_cctld=350,
            tech_gtld_cap=2_500,
            subdomain_cap=500,
            seen_all=seen_tranco,
        )
        for idx, dom in enumerate(tranco_picked):
            add_domain(dom, "tranco", rank_hint=idx + 1)
            # Add www. variant for top 2000 bare domains
            if idx < 2_000 and dom.count(".") == 1:
                add_domain(f"www.{dom}", "tranco_www", rank_hint=idx + 1)

    # 4. Cisco Umbrella Top 1M (rich in real subdomains)
    p_umbrella = download_cached(
        "umbrella.zip",
        [
            "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
            "https://raw.githubusercontent.com/adysec/top_1m_domains/main/umbrella.zip",
        ],
        cache_dir,
        refresh=refresh,
    )
    seen_umb: Set[str] = set()
    if p_umbrella:
        def umb_iter():
            for line in _iter_zip_lines(p_umbrella):
                if "," in line:
                    yield line.split(",", 1)[1]

        for idx, dom in enumerate(_stratified_collect(
            umb_iter(),
            top_n=8_000,
            per_cctld=200,
            tech_gtld_cap=1_200,
            subdomain_cap=2_500,
            seen_all=seen_umb,
        )):
            add_domain(dom, "cisco_umbrella", rank_hint=500 + idx)

    # 5. Chrome CrUX Global Top Lists
    p_crux = download_cached(
        "crux_current.csv.gz",
        ["https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz"],
        cache_dir,
        refresh=refresh,
    )
    if p_crux:
        crux_cc: Counter[str] = Counter()
        priority_set = set(PRIORITY_CCTLDS)
        with gzip.open(p_crux, "rt", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            next(reader, None)  # header
            for row in reader:
                if len(row) < 2:
                    continue
                origin, rank_str = row[0], row[1]
                try:
                    rank = int(rank_str)
                except ValueError:
                    continue
                dom = normalize_domain(origin)
                if not dom:
                    continue
                tld = get_tld(dom)
                if rank <= 10_000:
                    add_domain(dom, "crux", rank_hint=rank)
                elif rank <= 100_000 and tld in priority_set and crux_cc[tld] < 250:
                    crux_cc[tld] += 1
                    add_domain(dom, "crux", rank_hint=15_000 + crux_cc[tld] * 10)

    # 6. Cloudflare Radar Top 1M (sorted alphabetically; sample ccTLDs + evenly spaced)
    p_cf = download_cached(
        "cloudflare.zip",
        ["https://raw.githubusercontent.com/adysec/top_1m_domains/main/cloudflare.zip"],
        cache_dir,
        refresh=refresh,
    )
    if p_cf:
        cf_cc: Counter[str] = Counter()
        cf_tech = 0
        cf_general = 0
        priority_set = set(PRIORITY_CCTLDS)
        tech_set = set(TECH_GTLDS)
        for idx, line in enumerate(_iter_zip_lines(p_cf)):
            if idx == 0 and line.strip().lower() == "domain":
                continue
            dom = normalize_domain(line)
            if not dom:
                continue
            tld = get_tld(dom)
            if tld in priority_set and cf_cc[tld] < 120:
                cf_cc[tld] += 1
                add_domain(dom, "cloudflare_radar", rank_hint=20_000 + cf_cc[tld] * 50)
            elif tld in tech_set and cf_tech < 1_000 and idx % 7 == 0:
                cf_tech += 1
                add_domain(dom, "cloudflare_radar", rank_hint=25_000 + cf_tech)
            elif idx % 200 == 0 and cf_general < 3_000:
                cf_general += 1
                add_domain(dom, "cloudflare_radar", rank_hint=30_000 + cf_general)

    # 7. Majestic Million
    p_maj = download_cached(
        "majestic.zip",
        ["https://raw.githubusercontent.com/adysec/top_1m_domains/main/majestic.zip"],
        cache_dir,
        refresh=refresh,
    )
    seen_maj: Set[str] = set()
    if p_maj:
        def maj_iter():
            for idx, line in enumerate(_iter_zip_lines(p_maj)):
                if idx == 0 and "Domain" in line:
                    continue
                parts = line.split(",")
                if len(parts) >= 3:
                    yield parts[2]

        for idx, dom in enumerate(_stratified_collect(
            maj_iter(),
            top_n=3_500,
            per_cctld=120,
            tech_gtld_cap=600,
            subdomain_cap=0,
            seen_all=seen_maj,
        )):
            add_domain(dom, "majestic", rank_hint=1_000 + idx)

    # 8. HSTS Preload (Chromium + Mozilla) - targeted ccTLDs & tech TLDs
    p_ch_hsts = download_cached(
        "chromium_hsts.json",
        ["https://raw.githubusercontent.com/chromium/chromium/main/net/http/transport_security_state_static.json"],
        cache_dir,
        refresh=refresh,
    )
    if p_ch_hsts:
        try:
            raw_lines = [
                ln for ln in p_ch_hsts.read_text(encoding="utf-8", errors="replace").splitlines()
                if not ln.lstrip().startswith("//")
            ]
            hsts_data = json.loads("\n".join(raw_lines))
            hsts_cc: Counter[str] = Counter()
            hsts_tech = 0
            priority_set = set(PRIORITY_CCTLDS)
            for entry in hsts_data.get("entries", []):
                dom = normalize_domain(entry.get("name", ""))
                if not dom:
                    continue
                tld = get_tld(dom)
                if tld in priority_set and hsts_cc[tld] < 100:
                    hsts_cc[tld] += 1
                    add_domain(dom, "chromium_hsts", rank_hint=18_000 + hsts_cc[tld] * 50)
                elif tld in ("io", "dev", "cloud", "app", "ai", "org") and hsts_tech < 800:
                    hsts_tech += 1
                    add_domain(dom, "chromium_hsts", rank_hint=24_000 + hsts_tech)
        except Exception as exc:
            print(f"[harvester] warn: chromium_hsts parse error: {exc}", file=sys.stderr)

    p_mz_hsts = download_cached(
        "mozilla_hsts.inc",
        ["https://raw.githubusercontent.com/mozilla/gecko-dev/master/security/manager/ssl/nsSTSPreloadList.inc"],
        cache_dir,
        refresh=refresh,
    )
    if p_mz_hsts:
        mz_cc: Counter[str] = Counter()
        mz_tech = 0
        priority_set = set(PRIORITY_CCTLDS)
        in_entries = False
        for line in p_mz_hsts.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s == "%%":
                in_entries = not in_entries
                continue
            if not in_entries or not s or s.startswith("#"):
                continue
            dom_part = s.split(",", 1)[0].strip()
            dom = normalize_domain(dom_part)
            if not dom:
                continue
            tld = get_tld(dom)
            if tld in priority_set and mz_cc[tld] < 80:
                mz_cc[tld] += 1
                add_domain(dom, "mozilla_hsts", rank_hint=19_000 + mz_cc[tld] * 50)
            elif tld in ("io", "dev", "cloud", "app", "ai") and mz_tech < 600:
                mz_tech += 1
                add_domain(dom, "mozilla_hsts", rank_hint=25_000 + mz_tech)

    # Prioritize category seeds, multi-source consensus, and highest rank (avoids alphabetical truncation bias)
    def priority_key(item: Tuple[str, Set[str]]) -> Tuple[int, int, int, str]:
        dom, srcs = item
        is_seed = 0 if "category_seeds" in srcs else 1
        return (is_seed, -len(srcs), domain_rank.get(dom, 100_000), dom)

    sorted_items = sorted(domain_sources.items(), key=priority_key)
    if target_limit > 0:
        sorted_items = sorted_items[:target_limit]

    candidates: List[Dict[str, object]] = []
    for dom, srcs in sorted_items:
        candidates.append({
            "domain": dom,
            "category": infer_category(dom, seed_cat_map),
            "sources": sorted(srcs),
        })

    return candidates, dict(source_counts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Harvest foreign SNI candidates.")
    parser.add_argument("--cache-dir", type=Path, default=_DEFAULT_CACHE_DIR)
    parser.add_argument("--out", type=Path, default=_DEFAULT_CACHE_DIR / "candidates.jsonl")
    parser.add_argument("--limit", type=int, default=48_000)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()

    candidates, counts = harvest_all(cache_dir=args.cache_dir, refresh=args.refresh, target_limit=args.limit)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as f:
        for item in candidates:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")

    print(f"Harvested {len(candidates)} unique candidate domains -> {args.out}")
    print("Source contributions:", json.dumps(counts, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
