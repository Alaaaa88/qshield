#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""جواز هجرة التشفير الحي من آلاء أحمد الجهني
يحول نتيجة فحص الحوكمة إلى جواز قابل للتدقيق يوضح حالة التشفير وموعد الهجرة والمسؤول والدليل وبصمة آلاء
"""
import argparse, hashlib, json, os, sys
from datetime import date, timedelta
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sovereign_governance import scan, assess, ALAA_FINGERPRINT, AUTHOR

DEADLINES = {"critical": 30, "high": 90, "medium": 180, "governance": 90, "ok": 365, "pqc": 365}
OWNERS = {"critical": "قائد أمن التطبيقات", "high": "قائد أمن التطبيقات", "medium": "قائد المنصة", "governance": "مسؤول حوكمة البيانات", "ok": "قائد المنصة", "pqc": "قائد أمن التطبيقات"}

def build_passport(root, shelf_life_years=10, migration_years=2, quantum_years=12):
    files, findings = scan(root)
    result = assess(files, findings)
    today = date.today()
    items = []
    for finding in findings:
        risk = finding["risk"]
        items.append({
            "primitive": finding["primitive"],
            "risk": risk,
            "location": f'{finding["file"]}:{finding["line"]}',
            "threat": finding["threat"],
            "migration": finding["migration"],
            "owner": OWNERS.get(risk, "قائد أمن التطبيقات"),
            "due_date": (today + timedelta(days=DEADLINES.get(risk, 90))).isoformat(),
            "evidence": finding["evidence"],
        })
    mosca_margin = quantum_years - shelf_life_years - migration_years
    passport = {
        "passport": "Crypto Migration Passport",
        "author": AUTHOR,
        "alaa_fingerprint": ALAA_FINGERPRINT,
        "issued_at": today.isoformat(),
        "scanned_path": os.path.abspath(root),
        "files_scanned": files,
        "score": result.get("score"),
        "grade": result.get("grade"),
        "hndl_exposed": result.get("hndl"),
        "mosca": {
            "data_shelf_life_years": shelf_life_years,
            "migration_years": migration_years,
            "quantum_threat_years": quantum_years,
            "margin_years": mosca_margin,
            "too_late": mosca_margin < 0,
        },
        "items": items,
    }
    canonical = json.dumps(passport, ensure_ascii=False, sort_keys=True).encode("utf-8")
    passport["content_sha3_256"] = hashlib.sha3_256(canonical).hexdigest()
    return passport

def main():
    parser = argparse.ArgumentParser(description="Crypto Migration Passport by Alaa Aljohani")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--out", default="crypto-migration-passport.json")
    parser.add_argument("--shelf-life", type=float, default=10)
    parser.add_argument("--migration", type=float, default=2)
    parser.add_argument("--quantum", type=float, default=12)
    args = parser.parse_args()
    passport = build_passport(args.path, args.shelf_life, args.migration, args.quantum)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(passport, handle, ensure_ascii=False, indent=2)
    print(f'Passport issued score {passport["score"]} items {len(passport["items"])} file {args.out}')
    print(f'Fingerprint {ALAA_FINGERPRINT}')
    return 2 if passport["mosca"]["too_late"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
