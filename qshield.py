#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
QShield — مختبر آلاء للحوسبة الكمّية والأمن السيبراني
=====================================================
مشروع تعليمي عملي بنته آلاء أحمد الجهني بعد إكمال Stage 1
في تخصص الذكاء الاصطناعي بأكاديمية كاوست وعدم اختيارها لـ Stage 2.

يشتغل ببايثون صافي — بدون أي مكتبات خارجية:
    python3 qshield.py

يحتوي مختبرين حقيقيين (محاكاة رياضية دقيقة، مو رسوم وهمية):
1) Grover Search  — بحث كمّي يضخّم احتمال الإجابة الصحيحة
                    بالتداخل، فيجدها بخطوات ~√N بدل N.
2) BB84 QKD       — توزيع مفتاح تشفير بالفوتونات؛ أي متنصّت
                    (Eve) يترك أثرًا فيزيائيًا يُكشف بنسبة خطأ QBER.
"""
import math
import random


# ---------------------------------------------------------------- Grover
def grover(n_qubits: int = 6, target: int | None = None, seed: int = 7):
    """محاكاة Statevector دقيقة لخوارزمية غروفر."""
    rng = random.Random(seed)
    N = 2 ** n_qubits
    if target is None:
        target = rng.randrange(N)
    # تراكب منتظم: كل الحالات لها نفس السعة 1/√N
    amp = [1 / math.sqrt(N)] * N
    optimal = max(1, round(math.pi / 4 * math.sqrt(N)))
    history = [amp[target] ** 2]
    for _ in range(optimal):
        amp[target] *= -1                       # Oracle: قلب طور الهدف
        mean = sum(amp) / N                     # Diffusion: انعكاس حول المتوسط
        amp = [2 * mean - a for a in amp]
        history.append(amp[target] ** 2)
    return {"N": N, "target": target, "iterations": optimal,
            "prob_history": history, "final_prob": history[-1]}


# ------------------------------------------------------------------ BB84
def bb84(n_photons: int = 200, eavesdropper: bool = False, seed: int = 7):
    """محاكاة بروتوكول BB84 لتوزيع مفتاح كمّي آمن."""
    rng = random.Random(seed + (1 if eavesdropper else 0))
    alice_bits, alice_bases, bob_bases, bob_bits = [], [], [], []
    for _ in range(n_photons):
        bit, a_basis = rng.randint(0, 1), rng.choice("ZX")   # Z=مستقيم X=قطري
        sent_bit, sent_basis = bit, a_basis
        if eavesdropper:  # Eve تعترض وتقيس بقاعدة عشوائية ثم تعيد الإرسال
            eve_basis = rng.choice("ZX")
            if eve_basis != sent_basis:
                sent_bit = rng.randint(0, 1)   # القياس الخاطئ يدمّر الحالة
            sent_basis = eve_basis
        b_basis = rng.choice("ZX")
        measured = sent_bit if b_basis == sent_basis else rng.randint(0, 1)
        alice_bits.append(bit); alice_bases.append(a_basis)
        bob_bases.append(b_basis); bob_bits.append(measured)
    # Sifting: نحتفظ فقط بالمواضع التي تطابقت فيها القواعد
    key_a = [b for b, ab, bb in zip(alice_bits, alice_bases, bob_bases) if ab == bb]
    key_b = [b for b, ab, bb in zip(bob_bits, alice_bases, bob_bases) if ab == bb]
    errors = sum(1 for a, b in zip(key_a, key_b) if a != b)
    qber = errors / len(key_a) if key_a else 0.0
    return {"key_len": len(key_a), "errors": errors, "qber": qber,
            "secure": qber < 0.11, "key_preview": "".join(map(str, key_a[:32]))}


def demo():
    print("=" * 62)
    print("⚛️  QShield by Alaa Ahmed Aljohani — Quantum Cybersecurity Lab")
    print("=" * 62)
    g = grover(n_qubits=8)
    print(f"\n[1] Grover Search — البحث في {g['N']} احتمالًا")
    print(f"    الهدف المخفي: {g['target']}  |  خطوات كمّية: {g['iterations']}"
          f"  |  بحث كلاسيكي بالمتوسط: {g['N']//2} خطوة")
    for i, p in enumerate(g["prob_history"]):
        bar = "█" * round(p * 40)
        print(f"    بعد {i:2d} دورة: احتمال الهدف {p:6.1%} {bar}")
    for eve in (False, True):
        r = bb84(eavesdropper=eve)
        label = "مع متنصّتة Eve 👁️" if eve else "قناة نظيفة 🔒"
        verdict = "آمن ✅" if r["secure"] else "تم كشف التنصّت 🚨 أوقفوا المفتاح!"
        print(f"\n[2] BB84 — {label}")
        print(f"    طول المفتاح بعد الغربلة: {r['key_len']} بت | أخطاء: {r['errors']}"
              f" | QBER = {r['qber']:.1%}  →  {verdict}")
        print(f"    بداية المفتاح: {r['key_preview']}…")
    print("\nالخلاصة: الكمّ لا يسرّع البحث فقط — بل يجعل التنصّت نفسه قابلًا للكشف فيزيائيًا.")


if __name__ == "__main__":
    demo()
