import requests
import pandas as pd
import sys

# ======================================
# MITRE ATT&CK TTP Export Script
# Extract techniques used by an APT group
# ======================================

# Default group (APT29)
GROUP_ID = sys.argv[1] if len(sys.argv) > 1 else "G0016"

OUTPUT_FILE = f"{GROUP_ID}_TTPs.csv"

print("[*] Downloading MITRE ATT&CK dataset...")

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
data = requests.get(URL).json()

objects = data["objects"]

# ======================================
# Find group using MITRE Group ID
# ======================================

group_stix_id = None
group_name = ""

for obj in objects:

    if obj.get("type") != "intrusion-set":
        continue

    for ref in obj.get("external_references", []):
        if ref.get("external_id") == GROUP_ID:
            group_stix_id = obj["id"]
            group_name = obj.get("name", "")
            print(f"[+] Found group: {group_name}")
            break

if not group_stix_id:
    print("[-] Group not found")
    sys.exit()

# ======================================
# Find techniques used by the group
# ======================================

technique_ids = []

for obj in objects:
    if obj.get("type") == "relationship":
        if obj.get("source_ref") == group_stix_id and obj.get("relationship_type") == "uses":
            technique_ids.append(obj.get("target_ref"))

# ======================================
# Build parent technique mapping
# (for sub-techniques)
# ======================================

parent_map = {}

for rel in objects:
    if rel.get("type") == "relationship":
        if rel.get("relationship_type") == "subtechnique-of":
            child = rel.get("source_ref")
            parent = rel.get("target_ref")
            parent_map[child] = parent

# Quick lookup for techniques
attack_patterns = {
    obj["id"]: obj
    for obj in objects
    if obj.get("type") == "attack-pattern"
}

# ======================================
# Extract TTP details
# ======================================

rows = []

for tech_id in technique_ids:

    if tech_id not in attack_patterns:
        continue

    obj = attack_patterns[tech_id]

    name = obj.get("name", "")

    # Build full name if sub-technique
    if obj.get("x_mitre_is_subtechnique"):
        parent_id = parent_map.get(obj["id"])
        if parent_id and parent_id in attack_patterns:
            parent_name = attack_patterns[parent_id].get("name", "")
            name = f"{parent_name}: {name}"

    # Extract technique ID
    technique_id = ""

    for ref in obj.get("external_references", []):
        if ref.get("external_id", "").startswith("T"):
            technique_id = ref["external_id"]
            break

    description = obj.get("description", "")
    first_para = description.split("\n")[0]

    rows.append({
        "Technique ID": technique_id,
        "TTP Name": name,
        "Description": first_para
    })

print(f"[+] Extracted {len(rows)} techniques")

df = pd.DataFrame(rows)
df.to_csv(OUTPUT_FILE, index=False)

print(f"[✓] Output saved to {OUTPUT_FILE}")
