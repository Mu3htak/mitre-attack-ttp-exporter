# mitre-attack-ttp-exporter
Python tool to extract MITRE ATT&amp;CK techniques (TTPs) used by specific APT groups and export them to CSV for reporting and analysis.

# MITRE ATT&CK APT TTP Extractor

A Python tool to extract MITRE ATT&CK techniques used by specific APT groups and export them into a CSV file.

This is useful for:

- Red Team reporting
- Threat intelligence analysis
- MITRE ATT&CK mapping
- Security research
- Detection engineering

The script pulls data directly from the official MITRE ATT&CK dataset.

---

## Features

- Extract techniques used by any APT group
- Supports all MITRE ATT&CK groups
- Combines parent techniques with sub-techniques
- Extracts first paragraph description
- Outputs clean CSV ready for Excel or Google Sheets

---

## Installation

Clone the repository:
```
git clone https://github.com/YOURUSERNAME/mitre-apt-ttp-extractor.git
cd mitre-apt-ttp-extractor
```
Install dependencies:
```
pip install pandas requests
```
Usage

Run the script with a MITRE Group ID.

Example:
```
python mitre_export.py G0016
```
