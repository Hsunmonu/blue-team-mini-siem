@'
# Blue Team Mini-SIEM (Zeek-style logs → Detection-as-Code)

A lightweight, explainable detection lab that ingests simple Zeek-style CSV logs (conn, dns, http), runs high-signal rules
(Port Scan, DNS Tunneling Suspect, HTTP Brute-Force Suspect), and writes a compact `alerts.csv` you can triage in seconds.

## What’s inside
- `data/` — tiny CSVs that simulate conn, dns, and http logs.
- `scripts/make_sample_data.py` — regenerates the CSVs deterministically.
- `src/engine.py` — reads CSVs, applies rules, writes `alerts.csv`.
- `rules.yml` — human-readable thresholds and time windows.
- `reports/sample_findings.md` — short narrative you can reuse.

## Quickstart
```bash
python -m venv .venv && .\.venv\Scripts\activate
pip install -r requirements.txt
python scripts\make_sample_data.py
python src\engine.py --data_dir data --out alerts.csv
