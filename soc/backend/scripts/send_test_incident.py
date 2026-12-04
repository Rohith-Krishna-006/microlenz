"""Send example incidents into the running pipeline, as if they had just arrived from Rapid7.

  python scripts/send_test_incident.py                       # all files in samples/test_incidents/
  python scripts/send_test_incident.py 01_credential_phishing.json 03_new_type_no_history.json
  python scripts/send_test_incident.py --random 10           # 10 real Rapid7 incidents from the sample set

Each incident gets a fresh id and the current time, then is dropped into data/replay/. The running backend
picks it up within SOURCE_POLL_SECONDS: gateway -> masking -> model -> RAG -> LLM -> round-robin assignment,
and the analyst screen updates live.
"""
import argparse
import json
import random
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "samples" / "test_incidents"
REPLAY = ROOT / "data" / "replay"


def stamp(rec: dict) -> dict:
    rec = dict(rec)
    rec["source_ref"] = f"TEST-{uuid.uuid4().hex[:8].upper()}"
    rec["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*", help="file names in samples/test_incidents (default: all)")
    ap.add_argument("--random", type=int, default=0, help="send N random incidents from the 100 Rapid7 samples")
    a = ap.parse_args()
    if a.random:
        pool = [r for r in json.loads((ROOT / "samples" / "rapid7_sample_incidents.json").read_text(encoding="utf-8"))
                if not str(r.get("source_ref", "")).startswith("TEST-")]
        records = random.sample(pool, min(a.random, len(pool)))
    else:
        paths = [TESTS / f for f in a.files] if a.files else sorted(TESTS.glob("*.json"))
        records = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    records = [stamp(r) for r in records]
    REPLAY.mkdir(parents=True, exist_ok=True)
    out = REPLAY / f"test_{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:4]}.json"
    out.write_text(json.dumps(records, indent=2), encoding="utf-8")
    for r in records:
        print(f"queued  {r['source_ref']}  {r['title']}")
    print(f"\n{len(records)} incident(s) written to {out.relative_to(ROOT)} - watch the analyst screen.")


if __name__ == "__main__":
    main()
