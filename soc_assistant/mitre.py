import json
import urllib.request

from .config import DATA_DIR

MITRE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
MITRE_FILE = DATA_DIR / "enterprise-attack.json"


def download() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    urllib.request.urlretrieve(MITRE_URL, MITRE_FILE)


def load_techniques() -> list[dict]:
    with open(MITRE_FILE, encoding="utf-8") as f:
        bundle = json.load(f)

    techniques = []
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref:
            continue
        techniques.append({
            "id": ref["external_id"],
            "name": obj["name"],
            "url": ref.get("url", ""),
            "tactics": ", ".join(p["phase_name"] for p in obj.get("kill_chain_phases", [])),
            "platforms": ", ".join(obj.get("x_mitre_platforms", [])),
            "description": obj.get("description", ""),
        })
    return techniques


if __name__ == "__main__":
    download()
    print(f"{len(load_techniques())} techniques saved to {MITRE_FILE}")
