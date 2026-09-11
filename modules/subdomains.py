"""
krecon :: subdomains
تعداد النطاقات الفرعية باستخدام subfinder ثم crt.sh كاحتياط
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import requests


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


def _run_subfinder(domain: str) -> list[str]:
    """استدعاء subfinder واستخراج النطاقات الفرعية"""
    print(f"[*] Running subfinder for {domain} ...")
    try:
        proc = subprocess.run(
            ["subfinder", "-silent", "-d", domain],
            capture_output=True,
            text=True,
            timeout=120,
        )
        subs = [
            line.strip().lower()
            for line in proc.stdout.splitlines()
            if line.strip()
        ]
        print(f"[+] subfinder returned {len(subs)} subdomains")
        return subs
    except subprocess.TimeoutExpired:
        print("[*] subfinder timed out, skipping")
        return []
    except Exception as exc:
        print(f"[*] subfinder error: {exc}")
        return []


def _run_crtsh(domain: str, timeout: int = 15) -> list[str]:
    """جلب النطاقات الفرعية من crt.sh عبر الـ API"""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    print(f"[*] Querying crt.sh for *.{domain} ...")
    try:
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        entries = resp.json()
        subs: list[str] = []
        for entry in entries:
            # حقل name_value قد يحتوي على عدة نطاقات مفصولة بسطر جديد
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lower()
                # تجاهل النطاقات التي تبدأ بنجمة (wildcard)
                if name and not name.startswith("*"):
                    subs.append(name)
        print(f"[+] crt.sh returned {len(subs)} entries")
        return subs
    except requests.RequestException as exc:
        print(f"[*] crt.sh request failed: {exc}")
        return []
    except (json.JSONDecodeError, KeyError) as exc:
        print(f"[*] crt.sh parse error: {exc}")
        return []


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(domain: str, output_dir: str, config: dict) -> list[str]:
    """
    تشغيل تعداد النطاقات الفرعية: subfinder أولا ثم crt.sh كاحتياط
    يحفظ النتائج في output_dir/subdomains.txt ويعيد القائمة مرتبة
    """
    print(f"[*] Starting subdomain enumeration for {domain}")

    collected: set[str] = set()

    # ── المصدر الأول: subfinder ──
    if _have("subfinder"):
        collected.update(_run_subfinder(domain))
    else:
        # لم يتم العثور على subfinder، ننتقل إلى crt.sh
        print("[*] subfinder not found, falling back to crt.sh")

    # ── المصدر الثاني: crt.sh (احتياطي أو تكميلي) ──
    if not collected or not _have("subfinder"):
        timeout = config.get("timeout", 15)
        collected.update(_run_crtsh(domain, timeout=timeout))

    # ── إضافة النطاق الأصلي دائما ──
    collected.add(domain.lower())

    # ── إزالة التكرار والترتيب ──
    results = sorted(collected)

    # ── حفظ النتائج ──
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outfile = out / "subdomains.txt"
    outfile.write_text("\n".join(results) + "\n")

    print(f"[+] {len(results)} unique subdomains saved to {outfile}")
    return results
