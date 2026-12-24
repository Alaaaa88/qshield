#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sovereign Quantum Governance (SQG) — حوكمة السيادة الكمّية
==========================================================
By Alaa Ahmed Aljohani (@Alaaaa88) — part of the Sovereign ecosystem.

A real, runnable governance engine (pure Python, zero dependencies) that:
  1. Inventories cryptography in a codebase  -> a CBOM (Cryptographic BOM)
  2. Classifies every primitive by quantum risk (Shor / Grover / broken / PQC)
  3. Scores Harvest-Now-Decrypt-Later (HNDL) exposure
  4. Maps findings to governance controls (NCA ECC, PDPL, NIST PQC/CSF,
     SDAIA AI-ethics themes) — a mapping aid, not a certification claim
  5. Emits a board-ready Arabic RTL HTML report + machine-readable JSON
  6. Acts as a CI policy gate: exit code 2 when policy is violated

Usage:
    python3 sovereign_governance.py [path] [--html report.html] [--json report.json]
    python3 sovereign_governance.py --demo
"""
import argparse, hashlib, html, json, math, os, re, sys

# بصمة آلاء — توقيع المؤلفة داخل كل تقرير ومخرَج
ALAA_FINGERPRINT = "d9dfdf00b339930d035c0ddec204568f8d95d5261c0505a91f0010788749e7af"
AUTHOR = "Alaa Ahmed Aljohani (@Alaaaa88) — Sovereign, Medina"
from collections import Counter
from datetime import date

# ------------------------------------------------------------------- rules
# (pattern, primitive, risk, quantum_threat, migration, weight)
RULES = [
    (r"\bRSA\b|rsa[_-]?(1024|2048|3072|4096)|generate_?key.*rsa", "RSA", "critical",
     "Shor يكسره كليًا", "ML-KEM-768 (تبادل مفاتيح) + ML-DSA (توقيع)", 25),
    (r"\bECDSA\b|\bECDH\b|\bECC\b|secp256|prime256|P-256|P-384|elliptic", "ECC/ECDSA/ECDH", "critical",
     "Shor يكسره كليًا", "ML-KEM-768 + ML-DSA-65", 25),
    (r"\bDiffie|(?<![A-Za-z])DH(?![A-Za-z])|ffdhe", "Diffie-Hellman", "critical",
     "Shor يكسره كليًا", "ML-KEM-768", 25),
    (r"(?<!ML-)\bDSA\b", "DSA", "critical", "Shor يكسره كليًا", "ML-DSA-65", 25),
    (r"\bMD5\b|hashlib\.md5", "MD5", "critical", "مكسور كلاسيكيًا أصلًا", "SHA-256 أو SHA-3-256", 20),
    (r"\bSHA-?1\b|hashlib\.sha1", "SHA-1", "high", "تصادمات عملية موثقة", "SHA-256 أو SHA-3-256", 15),
    (r"\bDES\b|3DES|TripleDES|\bRC4\b", "DES/3DES/RC4", "critical", "مكسور / مفاتيح قصيرة", "AES-256-GCM أو ChaCha20-Poly1305", 20),
    (r"AES[-_ ]?128|aes_128", "AES-128", "medium",
     "Grover يقلّص قوته الفعالة إلى ~64 بت", "AES-256-GCM", 8),
    (r"TLSv1\.0|TLSv1\.1|SSLv3|ssl\.PROTOCOL_TLSv1\b", "TLS قديم", "high",
     "بروتوكولات مهجورة وثغرات معروفة", "TLS 1.3 مع تبادل مفاتيح هجين PQC", 15),
    (r"AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|api[_-]?key\s*=\s*['\"][^'\"]{12,}",
     "سرّ مكشوف في الكود", "critical", "تسريب فوري بلا حاجة لكمّ", "مدير أسرار + تدوير فوري للمفتاح", 30),
    (r"AES[-_ ]?256|aes_256|ChaCha20", "AES-256/ChaCha20", "ok",
     "مقاوم عمليًا حتى مع Grover", "أبقِه — راقب الإعدادات فقط", 0),
    (r"SHA-?256|SHA-?384|SHA-?512|SHA3|hashlib\.sha(256|384|512)", "SHA-2/SHA-3", "ok",
     "مقاوم عمليًا", "أبقِه", 0),
    (r"ML-KEM|Kyber", "ML-KEM (PQC)", "pqc", "معيار NIST لما بعد الكم", "جاهز للمستقبل ✅", 0),
    (r"ML-DSA|Dilithium", "ML-DSA (PQC)", "pqc", "معيار NIST لما بعد الكم", "جاهز للمستقبل ✅", 0),
    (r"SLH-DSA|SPHINCS", "SLH-DSA (PQC)", "pqc", "معيار NIST لما بعد الكم", "جاهز للمستقبل ✅", 0),
    (r"\bopenai\b|\banthropic\b|llm|gpt-|claude|transformers", "استخدام نموذج ذكاء اصطناعي", "governance",
     "يحتاج حوكمة بيانات وخصوصية ومراجعة بشرية", "سجلّ نماذج + تصنيف بيانات + مراجعة بشرية (SDAIA/PDPL)", 5),
]
COMPILED = [(re.compile(p, re.I), name, risk, threat, mig, w) for p, name, risk, threat, mig, w in RULES]
TEXT_EXT = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".c", ".cpp", ".h", ".hpp",
            ".cs", ".rs", ".sh", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".env"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

CONTROLS = {
    "critical": ["NCA ECC: حماية التشفير وإدارة المفاتيح", "PDPL: حماية البيانات الشخصية أثناء النقل والتخزين",
                 "NIST PQC: خطة هجرة ML-KEM/ML-DSA", "حوكمة داخلية: مالك مخاطرة + مهلة إغلاق ملزمة"],
    "high": ["NCA ECC: إدارة الثغرات والتحديثات", "NIST CSF: Protect — أمن البيانات"],
    "medium": ["NIST PQC: تقوية المفاتيح المتماثلة", "حوكمة داخلية: crypto-agility في التصميم"],
    "governance": ["SDAIA: أخلاقيات وحوكمة الذكاء الاصطناعي", "PDPL: أساس نظامي ومعالجة بيانات شخصية",
                   "حوكمة داخلية: سجلّ نماذج ومراجعة بشرية"],
    "ok": ["مراقبة دورية فقط"], "pqc": ["جاهزية ما بعد الكم — وثّق وشارك التجربة"],
}

def scan(root):
    findings, files = [], 0
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != "docs"]
        for fn in names:
            if fn == "sovereign_governance.py" or os.path.splitext(fn)[1].lower() not in TEXT_EXT:
                continue
            path = os.path.join(dirpath, fn)
            try:
                lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
            except OSError:
                continue
            files += 1
            for i, line in enumerate(lines, 1):
                for rx, name, risk, threat, mig, w in COMPILED:
                    if rx.search(line):
                        ev = line.strip()[:110]
                        if "سر" in name or "secret" in ev.lower() or "key" in ev.lower():
                            ev = ev.split("=")[0].strip() + " = <redacted>" if "=" in ev else "<redacted>"
                        findings.append({"file": os.path.relpath(path, root), "line": i,
                                         "primitive": name, "risk": risk, "threat": threat,
                                         "migration": mig, "weight": w, "evidence": ev})
                # أسرار عالية الإنتروبيا بلا كلمات مفتاحية
                for tok in re.findall(r"[A-Za-z0-9+/=_-]{32,}", line):
                    if len(set(tok)) > 18 and not tok.islower():
                        findings.append({"file": os.path.relpath(path, root), "line": i,
                            "primitive": "سرّ عالي الإنتروبيا محتمل", "risk": "high",
                            "threat": "تسريب سرّ بلا نمط معروف", "migration": "مدير أسرار + تدوير",
                            "weight": 15, "evidence": "<redacted>"})
                        break
    return files, findings

def assess(files, findings):
    seen, uniq = set(), []
    for f in findings:
        k = (f["file"], f["line"], f["primitive"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    findings = uniq
    by_risk = Counter(f["risk"] for f in findings)
    cbom = Counter(f["primitive"] for f in findings)
    # سقف لكل بدائية حتى لا تتضخم الدرجة بتكرار نفس الخطر
    per = {}
    for f in findings:
        per[f["primitive"]] = min(per.get(f["primitive"], 0) + f["weight"], f["weight"] * 2)
    raw = sum(per.values())
    score = max(0, 100 - min(100, raw))          # 100 = حوكمة كمّية ناضجة
    grade = ("A — سيادة كمّية" if score >= 90 else "B — جاهزية عالية" if score >= 75 else
             "C — هجرة مطلوبة" if score >= 50 else "D — تعرّض خطير" if score >= 25 else "F — أزمة حوكمة")
    hndl = by_risk.get("critical", 0) > 0
    roadmap = [
        ("الآن (0–30 يومًا)", "جرد CBOM كامل، تعيين مالك مخاطرة كمّية، إيقاف أي أسرار مكشوفة وتدويرها."),
        ("قريبًا (1–6 أشهر)", "تبادل مفاتيح هجين TLS 1.3 + ML-KEM، ترقية AES-128 إلى AES-256، إزالة MD5/SHA-1/DES."),
        ("متوسط (6–18 شهرًا)", "هجرة التوقيعات إلى ML-DSA، crypto-agility في كل خدمة، بوابة CI تمنع تشفيرًا ضعيفًا جديدًا."),
        ("بعيد (18 شهرًا+)", "إلغاء RSA/ECC نهائيًا، تدقيق مستقل، تقارير مجلس إدارة ربع سنوية عن الجاهزية الكمّية."),
    ]
    return {"author": AUTHOR, "alaa_fingerprint": ALAA_FINGERPRINT,
            "date": str(date.today()), "files_scanned": files, "findings": findings,
            "by_risk": dict(by_risk), "cbom": dict(cbom), "score": score, "grade": grade,
            "hndl_exposure": hndl, "roadmap": roadmap,
            "policy_pass": by_risk.get("critical", 0) == 0}

DEMO = """# نظام بنكي قديم — عيّنة للعرض
key = RSA.generate(2048)
curve = ECDSA(secp256r1)
digest = hashlib.md5(data)
cipher = AES_128_CBC
token = "api_key = 'sk-demo-not-a-real-secret-1234'"
# الهدف: ML-KEM-768 + AES-256-GCM + SHA-256
"""

def report_html(r, target):
    rows = "".join(
        f"<tr><td>{html.escape(f['primitive'])}</td><td>{f['risk']}</td>"
        f"<td dir=ltr>{html.escape(f['file'])}:{f['line']}</td>"
        f"<td>{html.escape(f['threat'])}</td><td>{html.escape(f['migration'])}</td></tr>"
        for f in r["findings"]) or "<tr><td colspan=5>لا نتائج — نظيف ✅</td></tr>"
    road = "".join(f"<li><b>{a}:</b> {b}</li>" for a, b in r["roadmap"])
    cbom = " · ".join(f"{k}: {v}" for k, v in r["cbom"].items()) or "—"
    return f"""<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>تقرير حوكمة السيادة الكمّية — SQG</title>
<style>body{{font-family:Georgia,Tahoma,serif;background:#f3efe6;color:#191914;max-width:1000px;margin:auto;padding:28px;line-height:1.9}}
.card{{background:#fffdf6;border:1.5px solid #191914;box-shadow:6px 6px 0 #c9a86a;padding:22px;margin:16px 0}}
.big{{font-size:56px;font-weight:900;color:#14532d}}table{{width:100%;border-collapse:collapse}}
td,th{{border-bottom:1px solid #99937f;padding:8px;text-align:right}}</style></head><body>
<h1>⚛️ حوكمة السيادة الكمّية — Sovereign Quantum Governance</h1>
<p>بواسطة آلاء أحمد الجهني (@Alaaaa88) · الهدف: {html.escape(str(target))} · {r['date']}</p>
<div class="card"><div class="big">{r['score']}/100</div><b>{r['grade']}</b>
<p>ملفات مفحوصة: {r['files_scanned']} · نتائج: {len(r['findings'])} ·
تعرّض Harvest-Now-Decrypt-Later: {'🚨 نعم' if r['hndl_exposure'] else '✅ لا'} ·
بوابة السياسة: {'✅ ناجحة' if r['policy_pass'] else '🚨 فاشلة — ممنوع الإطلاق'}</p>
<p>CBOM: {html.escape(cbom)}</p></div>
<div class="card"><h2>النتائج وخطة الهجرة</h2><table>
<tr><th>البدائية</th><th>الخطر</th><th>الموقع</th><th>التهديد الكمّي</th><th>الهجرة</th></tr>{rows}</table></div>
<div class="card"><h2>خارطة طريق الحوكمة</h2><ul>{road}</ul>
<p>ربط ضوابط إرشادي: NCA ECC · PDPL · NIST PQC/CSF · SDAIA AI Ethics — أداة حوكمة، ليست شهادة امتثال.</p></div>
</body></html>"""

def mosca(x, y, z):
    """معادلة موسكا: X عمر سرية البيانات + Y زمن الهجرة > Z زمن الحاسوب الكمّي = فات الأوان."""
    return {"data_lifetime_years": x, "migration_years": y, "quantum_years": z,
            "too_late": x + y > z,
            "verdict": "🚨 ابدأ الهجرة الآن — البيانات ستُفك قبل اكتمالها" if x + y > z
                       else "✅ عندك هامش، بس الهجرة لازم تبدأ قبل نفاد الهامش"}

def sarif(r):
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      "runs": [{"tool": {"driver": {"name": "Sovereign Quantum Governance", "version": "2.0",
        "informationUri": "https://github.com/Alaaaa88",
        "rules": [{"id": f["primitive"], "shortDescription": {"text": f["threat"]}} for f in r["findings"]]}},
        "results": [{"ruleId": f["primitive"],
          "level": "error" if f["risk"] in ("critical", "high") else "warning",
          "message": {"text": f"{f['primitive']}: {f['threat']} → {f['migration']}"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
            "region": {"startLine": f["line"]}}}]} for f in r["findings"]],
        "properties": {"alaa_fingerprint": ALAA_FINGERPRINT, "score": r["score"]}}]}

def cyclonedx_cbom(r):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
      "metadata": {"authors": [{"name": AUTHOR}],
        "properties": [{"name": "alaa:fingerprint", "value": ALAA_FINGERPRINT},
                       {"name": "sqg:score", "value": str(r["score"])}]},
      "components": [{"type": "cryptographic-asset", "name": k,
        "cryptoProperties": {"assetType": "algorithm"},
        "properties": [{"name": "sqg:occurrences", "value": str(v)}]}
        for k, v in r["cbom"].items()]}

def main():
    ap = argparse.ArgumentParser(description="Sovereign Quantum Governance scanner")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--html"), ap.add_argument("--json"), ap.add_argument("--demo", action="store_true")
    ap.add_argument("--sarif"), ap.add_argument("--cbom"), ap.add_argument("--strict", action="store_true")
    ap.add_argument("--mosca", nargs=3, type=float, metavar=("X","Y","Z"))
    a = ap.parse_args()
    if a.mosca:
        m = mosca(*a.mosca); print(json.dumps(m, ensure_ascii=False, indent=2))
        print("بصمة آلاء:", ALAA_FINGERPRINT); sys.exit(2 if m["too_late"] else 0)
    if a.demo:
        import tempfile
        d = tempfile.mkdtemp(); open(os.path.join(d, "legacy_bank.py"), "w").write(DEMO); target = d + " (demo)"
    else:
        target = a.path
    files, findings = scan(target.split(" (")[0])
    r = assess(files, findings)
    print("=" * 66)
    print("⚛️  Sovereign Quantum Governance — حوكمة السيادة الكمّية | Alaa Aljohani")
    print("=" * 66)
    print(f"الهدف: {target} | ملفات: {files} | نتائج: {len(findings)}")
    print(f"درجة الحوكمة الكمّية: {r['score']}/100 — {r['grade']}")
    print(f"HNDL exposure: {'🚨 نعم — بيانات اليوم قد تُفك غدًا' if r['hndl_exposure'] else '✅ لا'}")
    for f in findings:
        print(f"  [{f['risk']:10}] {f['primitive']:28} {f['file']}:{f['line']} → {f['migration']}")
    print("\nخارطة الطريق:")
    for when, what in r["roadmap"]:
        print(f"  • {when}: {what}")
    if a.html:
        open(a.html, "w", encoding="utf-8").write(report_html(r, target)); print(f"\n📄 تقرير HTML: {a.html}")
    if a.sarif:
        json.dump(sarif(r), open(a.sarif, "w", encoding="utf-8"), ensure_ascii=False, indent=2); print(f"🛡️ SARIF: {a.sarif}")
    if a.cbom:
        json.dump(cyclonedx_cbom(r), open(a.cbom, "w", encoding="utf-8"), ensure_ascii=False, indent=2); print(f"🧬 CycloneDX CBOM: {a.cbom}")
    print(f"بصمة آلاء: {ALAA_FINGERPRINT}")
    if a.json:
        json.dump(r, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2); print(f"🧾 JSON: {a.json}")
    print(f"\nبوابة السياسة: {'✅ ناجحة' if r['policy_pass'] else '🚨 فاشلة — exit 2'}")
    sys.exit(0 if (r["policy_pass"] and not (a.strict and r["by_risk"].get("high",0))) else 2)

if __name__ == "__main__":
    main()
