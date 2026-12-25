# QShield ⚛️ Quantum Cybersecurity Lab

**By Alaa Ahmed Aljohani** — Application Security & Post-Quantum Governance engineer from Medina, Saudi Arabia.
Instead of waiting for a seat, I built a quantum lab.

## Run it
```bash
python3 qshield.py     # pure Python, zero dependencies
```
Or open `index.html` in any browser for the interactive version.

## Sovereign Vault — real file encryption (not a simulation)
```bash
python3 sovereign_vault.py encrypt secret.pdf
python3 sovereign_vault.py decrypt secret.pdf.svlt
python3 sovereign_vault.py selftest   # RFC 8439 test vector + tamper detection
```
ChaCha20-Poly1305 AEAD (RFC 8439) with a 256-bit key derived by scrypt and a
SHA3-256 integrity digest. 256-bit symmetric crypto keeps ~128-bit security
against Grover, so this is working quantum-resistant defense today; the file
format is ready for ML-KEM key exchange later. The Grover/BB84 pages are the
teaching layer that explains why — the vault and governance engine are the
real tools.

## Sovereign Quantum Governance (SQG)
```bash
python3 sovereign_governance.py . --html report.html --json report.json
python3 sovereign_governance.py --demo
```
A runnable governance engine: CBOM inventory of every cryptographic primitive,
quantum-risk classification (Shor/Grover/broken/PQC), Harvest-Now-Decrypt-Later
exposure scoring, control mapping (NCA ECC, PDPL, NIST PQC/CSF, SDAIA AI-ethics
themes), an Arabic RTL board report, and a CI policy gate (exit 2 on critical
findings). QShield itself passes its own gate at 100/100. See
`docs/إطار-حوكمة-السيادة-الكمية.md`.


## Crypto Migration Passport
```bash
python3 crypto_migration_passport.py . --out crypto-migration-passport.json
```
A living passport for post quantum migration with inventory and risk and replacement and owner and deadline and code evidence and Mosca margin and audit hash

## What's inside
1. **Grover search** — exact statevector simulation. Finds a hidden value among
   256 possibilities in ~13 quantum iterations (98.6% success) vs ~128 classical
   steps on average, by amplifying the target amplitude through interference.
2. **BB84 quantum key distribution** — photon-based key exchange. Clean channel:
   QBER = 0%. With an eavesdropper (Eve): QBER ≈ 25%, far above the 11% security
   threshold — physics itself exposes the interception.

## Why
Quantum computing meets cybersecurity: the same physics that speeds up search
also makes eavesdropping detectable. This is an educational simulation running
on a classical computer, not a real quantum computer.

## Part of the Sovereign ecosystem
QShield is the educational quantum layer of Alaa's Sovereign projects:
- [Sovereign Sentinel AI](https://github.com/Alaaaa88/sovereign-sentinel-ai) — SAST platform (AST analysis, taint tracking, CWE-mapped reports, GitHub Actions gate)
- [SovereignVault_Titan.cpp](https://github.com/Alaaaa88/SovereignVault_Titan.cpp) — hardware-accelerated post-quantum cryptography engine (C++, AVX-512/SIMD)
- Sovereign-Quantum-Vault — PQC core reported at sub-microsecond latency

Grover shows *why* quantum search threatens classical assumptions; BB84 shows
*how* quantum physics protects a key; SovereignVault-Titan builds the
post-quantum defenses. One story, three layers.

## Contact
GitHub: [@Alaaaa88](https://github.com/Alaaaa88) · LinkedIn: Alaa Aljohani (Application Security & Systems Engineering)
Message Alaa if you want a walkthrough of how it was built, step by step.

## Hardening & Alaa's fingerprint
Every report, CBOM, SARIF file and vault audit entry carries Alaa's
fingerprint `d9dfdf00b339930d035c0ddec204568f8d95d5261c0505a91f0010788749e7af`
(SHA3-256 of her Sovereign identity string). Governance exports CycloneDX
CBOM + SARIF for GitHub code scanning, redacts secret evidence, detects
high-entropy secrets, caps per-primitive scoring, supports `--strict` CI
gating and Mosca's inequality (`--mosca X Y Z`). The vault adds key
commitment (wrong passwords fail before decryption), atomic writes, and a
hash-chained audit log.
