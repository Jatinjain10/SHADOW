# SHADOW Final Workstation

## Included
- All original SHADOW modules: Overview/Command Centre, Network Explorer, Entity Intelligence,
  Community Detection, Anomaly Detection, Timeline Analysis, Investigation Board, Reports,
  and Data Management.
- Network security modules: Traffic Analyzer (PCAP/PCAPNG), Nmap Workstation,
  Wireshark Workstation, Alerts Centre.
- One-command launcher: `./start.sh`.

## Install
Copy `app_final.py` and `start.sh` into the existing `~/SHADOW` project folder.
Do not replace `backend/` or `data/shadow.db`.

Run:
```bash
cd ~/SHADOW
chmod +x start.sh
./start.sh
```

The final frontend uses port 8502 to avoid clashing with an older Streamlit page on 8501.
The existing FastAPI backend remains on port 8000.

## Safety / accuracy
Nmap scans are limited to private IPv4 and loopback targets. Custom scans are limited to
TCP connect scans and a bounded port list; arbitrary shell flags, stealth/evasion, and
exploit scripts are not passed through. Only scan systems/networks for which you have
permission.

Traffic metrics are calculated from the capture uploaded by the user. Alert entries are
heuristic review indicators, not confirmed threat detections. Wireshark live capture depends
on local Linux capture permissions.
