# Script to download official Enterprise ATT&CK STIX bundle and build attack_techniques.json per SPEC §16
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
TARGET_FILE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "data", "attack_techniques.json"))

# Techniques mapped in Sentinel-X per SPEC §16
MAPPED_IDS = {
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1595": "Active Scanning",
    "T1595.002": "Vulnerability Scanning",
    "T1595.003": "Wordlist Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1499": "Endpoint Denial of Service",
}

def build_attack_subset():
    print(f"Downloading Enterprise ATT&CK STIX bundle from: {STIX_URL}")
    headers = {"User-Agent": "Sentinel-X-Build/1.0"}
    req = urllib.request.Request(STIX_URL, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"[ERROR] Failed to download STIX bundle: {e}")
        # If offline and file already exists, do not overwrite with empty
        if os.path.exists(TARGET_FILE):
            print(f"Existing file found at {TARGET_FILE}, retaining.")
            return True
        sys.exit(1)

    objects = data.get("objects", [])
    spec_version = data.get("spec_version", "2.1")
    attack_version = "v15.1"  # Default fallback

    # Look for attack version in identity or x-mitre-collection
    for obj in objects:
        if obj.get("type") == "x-mitre-collection":
            attack_version = obj.get("x_mitre_version", attack_version)
            break

    techniques = []
    for obj in objects:
        if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
            ext_refs = obj.get("external_references", [])
            for ref in ext_refs:
                if ref.get("source_name") == "mitre-attack":
                    tech_id = ref.get("external_id")
                    if tech_id in MAPPED_IDS:
                        # Extract tactics
                        tactics = [kc.get("phase_name") for kc in obj.get("kill_chain_phases", []) if kc.get("kill_chain_name") == "mitre-attack"]
                        techniques.append({
                            "id": tech_id,
                            "name": obj.get("name"),
                            "description": obj.get("description", "")[:500] + "...",
                            "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
                            "tactics": tactics,
                            "url": ref.get("url"),
                        })

    # Sort techniques by id
    techniques.sort(key=lambda t: t["id"])

    result = {
        "attack_version": attack_version,
        "retrieved_on": datetime.now(timezone.utc).isoformat(),
        "source": "MITRE Enterprise ATT&CK STIX 2.1",
        "techniques": techniques,
    }

    os.makedirs(os.path.dirname(TARGET_FILE), exist_ok=True)
    with open(TARGET_FILE, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(f"Successfully generated {TARGET_FILE} with {len(techniques)} mapped techniques.")
    return True

if __name__ == "__main__":
    build_attack_subset()
