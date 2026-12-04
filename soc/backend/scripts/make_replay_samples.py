"""Build replay samples: the 100 Rapid7 InsightIDR incidents from the classifier data + three test cases."""
import json
import sys
from pathlib import Path

import pandas as pd

src = Path(sys.argv[1])
out = Path(sys.argv[2])
raw = pd.read_excel(src, header=None)
hdr = next(i for i in range(5) if "alert_id" in raw.iloc[i].astype(str).tolist())
df = raw.iloc[hdr + 1:].reset_index(drop=True)
df.columns = raw.iloc[hdr].astype(str).tolist()
records = []
for _, r in df.iterrows():
    rec = {k: (None if pd.isna(v) else str(v)) for k, v in r.items()}
    rec["source_ref"] = rec.pop("alert_id")
    records.append(rec)
records += [
    {"source_ref": "TEST-PII-1", "timestamp": "2026-12-03T09:02:00Z", "product": "RAPID7_INSIGHTIDR", "alert_category": "CredentialAccess",
     "title": "Multiple failed logins followed by a successful login", "severity": "High", "mitre_techniques": "T1110",
     "description": "27 failed logins for j.mehta@vertex-logistics.example from 185.220.101.47 within 4 minutes, then a successful sign-in on WS-FIN-014. Reported by Pradeep Kumar (+91 98450 12345).",
     "affected_user": "j.mehta@vertex-logistics.example", "affected_device": "WS-FIN-014", "source_ip": "185.220.101.47",
     "tenant_id": "33bf9caf-cbd4-4687-9267-7fa10941745a", "client": "Vertex Logistics"},
    {"source_ref": "TEST-NEW-1", "timestamp": "2026-12-03T09:10:00Z", "product": "RAPID7_INSIGHTIDR", "alert_category": "Impact",
     "title": "Suspicious drone telemetry spoofing on warehouse network", "severity": "Medium",
     "description": "Spoofed telemetry packets from 10.40.7.12 impersonating warehouse drone controller DRN-CTRL-07 were detected by the network sensor.",
     "affected_device": "DRN-CTRL-07", "source_ip": "10.40.7.12", "client": "Vertex Logistics"},
    {"source_ref": "TEST-NONSOC-1", "timestamp": "2026-12-03T09:15:00Z", "product": "RAPID7_INSIGHTIDR",
     "title": "Lunch menu for Friday", "severity": "Low", "description": "Pizza and salad bar in the cafeteria from 12:30."},
]
out.write_text(json.dumps(records, indent=1), encoding="utf-8")
print(len(records), "records ->", out)
