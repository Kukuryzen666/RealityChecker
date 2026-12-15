"""
Configuration, risk scoring weights, and SNI databases for Reality.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set

# Default scan settings
COMMON_PORTS = (80, 443, 4433, 5443, 6443, 7443, 8080, 8443, 8880, 9443, 10443,
                2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096)
COMMON_SNI_PROFILES = (
    "www.microsoft.com", "www.apple.com", "www.google.com", "dl.google.com",
    "www.cloudflare.com", "yahoo.com", "login.yahoo.com", "github.com",
    "www.amazon.com", "aws.amazon.com", "www.samsung.com", "www.nvidia.com",
    "steampowered.com", "discord.com", "www.bing.com", "www.wikipedia.org",
    "www.hetzner.de", "ubuntu.com", "archlinux.org", "www.mozilla.org",
    "www.intel.com", "www.amd.com", "www.oracle.com", "www.digitalocean.com",
    "www.ovhcloud.com", "www.debian.org", "www.python.org", "www.kernel.org",
    "www.adobe.com", "www.ibm.com",
)
DEFAULT_TIMEOUT = 3.5  # seconds
DEFAULT_CONCURRENCY = 64
MAX_CONCURRENCY = 256
MAX_SCAN_TARGETS = 65_536
DEFAULT_HTTPS_PORT = 443
DEFAULT_HTTP_PORT = 80

# Preset lists of foreign SNIs commonly tested or used with VLESS Reality
POPULAR_FOREIGN_SNIS: Dict[str, List[str]] = {
    "tech_giants": [
        "gateway.icloud.com",
        "swdist.apple.com",
        "dl.google.com",
        "www.microsoft.com",
        "addons.mozilla.org",
        "www.samsung.com",
    ],
    "cdn_cloud": [
        "www.cloudflare.com",
        "cdnjs.cloudflare.com",
        "aws.amazon.com",
        "s3.amazonaws.com",
        "azure.microsoft.com",
        "fastly.com",
    ],
    "european_mirrors": [
        "mirror.hetzner.de",
        "archive.ubuntu.com",
        "launchpad.net",
        "deb.debian.org",
        "geo.mirror.pkgbuild.com",
        "cdimage.debian.org",
    ],
    "media_streaming": [
        "www.spotify.com",
        "discord.com",
        "steamcommunity.com",
        "store.steampowered.com",
        "www.nvidia.com",
    ]
}

# Flattened list of top recommended SNIs for general subnet probing
DEFAULT_SNI_LIST: List[str] = [
    "gateway.icloud.com",
    "www.microsoft.com",
    "dl.google.com",
    "www.cloudflare.com",
    "addons.mozilla.org",
    "swdist.apple.com",
    "aws.amazon.com",
    "mirror.hetzner.de",
    "launchpad.net",
    "store.steampowered.com",
]

# Known hosting providers actively monitored or blocked by censors (e.g. RKN TSPU, GFW)
# ASN -> Provider Information and Base Hosting Risk Factor (0.0 to 1.0)
KNOWN_HOSTING_ASNS: Dict[int, Dict[str, any]] = {
    24940: {"name": "Hetzner Online GmbH", "risk": 0.85, "popular_vpns": True},
    14061: {"name": "DigitalOcean, LLC", "risk": 0.80, "popular_vpns": True},
    16276: {"name": "OVH SAS", "risk": 0.75, "popular_vpns": True},
    20473: {"name": "The Constant Company (Vultr)", "risk": 0.80, "popular_vpns": True},
    63949: {"name": "Akamai Connected Cloud (Linode)", "risk": 0.75, "popular_vpns": True},
    51167: {"name": "Contabo GmbH", "risk": 0.85, "popular_vpns": True},
    12876: {"name": "Scaleway S.A.S.", "risk": 0.70, "popular_vpns": True},
    31898: {"name": "Oracle Corporation", "risk": 0.75, "popular_vpns": True},
    16509: {"name": "Amazon.com, Inc. (AWS)", "risk": 0.65, "popular_vpns": True},
    15169: {"name": "Google LLC", "risk": 0.60, "popular_vpns": False},
    8075:  {"name": "Microsoft Corporation (Azure)", "risk": 0.65, "popular_vpns": True},
    45102: {"name": "Alibaba Cloud", "risk": 0.70, "popular_vpns": True},
    20001: {"name": "Tencent Cloud", "risk": 0.70, "popular_vpns": True},
    60781: {"name": "LeaseWeb Netherlands B.V.", "risk": 0.75, "popular_vpns": True},
    47583: {"name": "Hostinger International", "risk": 0.75, "popular_vpns": True},
    212238: {"name": "Datacamp Limited", "risk": 0.85, "popular_vpns": True},
    213887: {"name": "WAIcore Ltd", "risk": 0.85, "popular_vpns": True},
    44477: {"name": "Stark Industries Solutions", "risk": 0.90, "popular_vpns": True},
    210644: {"name": "Aeza Group", "risk": 0.85, "popular_vpns": True},
    51396: {"name": "Pfcloud", "risk": 0.85, "popular_vpns": True},
    49981: {"name": "WorldStream B.V.", "risk": 0.75, "popular_vpns": True},
    9009:  {"name": "M247 Europe SRL", "risk": 0.80, "popular_vpns": True},
    25369: {"name": "Hydra Communications", "risk": 0.80, "popular_vpns": True},
    209588: {"name": "Flyservers", "risk": 0.85, "popular_vpns": True},
    208091: {"name": "FirstByte / ITG", "risk": 0.80, "popular_vpns": True},
    53667: {"name": "FranTech Solutions (BuyVM)", "risk": 0.80, "popular_vpns": True},
    49505: {"name": "Selectel Ltd.", "risk": 0.70, "popular_vpns": True},
    197695: {"name": "Domain names registrar REG.RU", "risk": 0.70, "popular_vpns": True},
    199524: {"name": "G-Core Labs S.A.", "risk": 0.75, "popular_vpns": True},
}

# ASNs officially belonging to global CDN / Edge / Cloud providers
CDN_ASNS: Set[int] = {
    13335,   # Cloudflare
    20940,   # Akamai
    16625,   # Akamai
    54113,   # Fastly
    16509,   # AWS / CloudFront
    14618,   # AWS
    15169,   # Google
    396982,  # Google Cloud
    8075,    # Microsoft / Azure Front Door
    199524,  # G-Core
    60068,   # CDN77 / Datacamp
    212238,  # Datacamp / CDN77
    197068,  # EdgeCenter
    200350,  # Qrator
    51559,   # DDoS-Guard
    30148,   # Sucuri / GoDaddy CDN
    22822,   # Limelight / Edgio
    15133,   # EdgeCast / Edgio
}

# Major ASN mappings for SNI ownership (to detect ASN vs SNI mismatch)
SNI_OWNER_ASNS: Dict[str, Set[int]] = {
    "apple.com": {714, 6185, 13335, 20940, 16625},
    "icloud.com": {714, 6185, 13335, 20940, 16625},
    "microsoft.com": {8075, 8068, 8069, 13335, 20940},
    "google.com": {15169, 396982},
    "google-analytics.com": {15169, 396982},
    "googletagmanager.com": {15169, 396982},
    "googleapis.com": {15169, 396982},
    "gstatic.com": {15169, 396982},
    "youtube.com": {15169, 396982},
    "cloudflare.com": {13335},
    "mozilla.org": {13335, 16509},
    "amazon.com": {16509, 14618},
    "samsung.com": {13335, 20940, 16509},
    "spotify.com": {15169, 13335, 16509},
    "discord.com": {13335},
    "steampowered.com": {32590, 13335, 20940},
    "github.com": {36459, 8075, 54113},
    "amd.com": {13335, 20940, 16509},
    "nvidia.com": {13335, 20940, 16509, 54113},
    "twitch.tv": {16509, 54113, 46489},
    "yahoo.com": {26101, 36647, 10310, 54113},
    "hetzner.de": {24940},
    "ubuntu.com": {41231, 13335, 16509},
    "debian.org": {13335, 16509, 24940, 16276},
}

# Reserved / placeholder TLDs & domains that are not real websites
PLACEHOLDER_TLDS = (
    ".invalid", ".local", ".localhost", ".localdomain", ".internal",
    ".lan", ".home", ".corp", ".arpa", ".example", ".test",
)
PLACEHOLDER_EXACT_DOMAINS = {
    "localhost", "local", "invalid", "internal", "unknown",
    "parking", "default", "example.com", "example.org", "example.net",
    "probe-test-sni.org",
}

# Reverse DNS hosting patterns indicating VPS infrastructure
VPS_PTR_PATTERNS = [
    "your-server.de",
    "hetzner",
    "vultrusercontent.com",
    "linode.com",
    "members.linode.com",
    "digitalocean.com",
    "ovh.net",
    "ovh.ca",
    "contaboserver.net",
    "scaleway.com",
    "compute.amazonaws.com",
    "googleusercontent.com",
    "cloudapp.net",
    "azure.com",
    "hostinger",
    "waicore",
    "instance",
    "aeza",
    "stark",
    "vps",
    "vds",
    "dedicated",
    "static",
    "server",
]

# Known public Certificate Authorities (to distinguish real CA-issued IP certs from self-signed)
TRUSTED_CA_ORGS = (
    "let's encrypt", "zerossl", "google trust services", "sectigo",
    "digicert", "globalsign", "buypass", "ssl corp", "amazon", "cloudflare",
    "identrust", "entrust", "godaddy", "comodo",
)

# Ban Risk Calculation Weights (Total 100 points)
WEIGHTS = {
    "asn_sni_mismatch": 30,    # SNI domain owner ASN does not match server IP ASN
    "port_80_closed": 20,      # Port 443 open with TLS, but port 80 closed (classic proxy giveaway)
    "ptr_vps_leak": 15,        # Reverse DNS clearly indicates generic VPS/hosting
    "tls_not_13_or_no_h2": 15, # TLS 1.3 or ALPN h2 missing (Reality requirement)
    "hosting_asn_reputation": 10, # Target subnet is on a heavily targeted VPS hosting provider
    "fallback_anomaly": 10,    # Inconsistent HTTP headers / response during fallback probe
}

# Subnet Doom Statuses
SUBNET_STATUS_DOOMED = "DOOMED"   # Пизда подсети (высокий риск блокировки)
SUBNET_STATUS_WARNING = "WARNING" # Под угрозой (есть аномалии)
SUBNET_STATUS_INSUFFICIENT = "INSUFFICIENT_DATA"
SUBNET_STATUS_CLEAN = "CLEAN"     # Чистая / безопасная подсеть

