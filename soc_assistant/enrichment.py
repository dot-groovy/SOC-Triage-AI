import time

import requests_cache

from .config import ABUSEIPDB_API_KEY, DATA_DIR, VT_API_KEY
from .ioc import is_public_ip

DATA_DIR.mkdir(exist_ok=True)
_session = requests_cache.CachedSession(str(DATA_DIR / "enrichment_cache"), expire_after=86400)

VT_URL = "https://www.virustotal.com/api/v3"
VT_ENDPOINTS = {"ipv4": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}
VT_PAUSE_SECONDS = 15


def query_virustotal(kind: str, value: str) -> dict:
    r = _session.get(f"{VT_URL}/{VT_ENDPOINTS[kind]}/{value}", headers={"x-apikey": VT_API_KEY}, timeout=20)
    if not r.from_cache:
        time.sleep(VT_PAUSE_SECONDS)
    if r.status_code == 404:
        return {"found": False}
    r.raise_for_status()
    attrs = r.json()["data"]["attributes"]
    stats = attrs.get("last_analysis_stats", {})
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "reputation": attrs.get("reputation"),
        "tags": attrs.get("tags", []),
    }


def query_abuseipdb(ip: str) -> dict:
    r = _session.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=20,
    )
    r.raise_for_status()
    d = r.json()["data"]
    return {
        "abuse_score": d.get("abuseConfidenceScore", 0),
        "total_reports": d.get("totalReports", 0),
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
        "tor": d.get("isTor"),
    }


def _safe(func, *args) -> dict:
    try:
        return func(*args)
    except Exception as e:
        return {"error": str(e)}


def enrich(iocs: dict[str, list[str]]) -> dict[str, dict]:
    results = {}
    for kind, values in iocs.items():
        for value in values:
            if kind == "ipv4" and not is_public_ip(value):
                continue
            info = {"type": kind}
            if VT_API_KEY:
                info["virustotal"] = _safe(query_virustotal, kind, value)
            if kind == "ipv4" and ABUSEIPDB_API_KEY:
                info["abuseipdb"] = _safe(query_abuseipdb, value)
            results[value] = info
    return results
