"""
krecon :: urls
اكتشاف الروابط عبر الأرشيفات (سلبي) والزحف (نشط)
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


def _run_tool(cmd: list[str], label: str, timeout: int = 120) -> list[str]:
    """
    تشغيل أداة خارجية وإرجاع الأسطر غير الفارغة من stdout
    يتعامل مع انتهاء المهلة والأخطاء بشكل آمن
    """
    print(f"[*] Running {label} ...")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        lines = [
            line.strip()
            for line in proc.stdout.splitlines()
            if line.strip()
        ]
        print(f"[+] {label} returned {len(lines)} URLs")
        return lines
    except subprocess.TimeoutExpired:
        print(f"[!] {label} timed out after {timeout}s, skipping")
        return []
    except FileNotFoundError:
        # الأداة غير موجودة رغم أن _have أعادت True (حالة نادرة)
        print(f"[!] {label} binary not found, skipping")
        return []
    except Exception as exc:
        print(f"[!] {label} error: {exc}")
        return []


# ── المرحلة السلبية: أرشيفات ─────────────────────────────────

def _passive(domains: list[str]) -> list[str]:
    """
    جمع الروابط من الأرشيفات بدون إرسال أي طلب للهدف
    المصادر: gau و waybackurls
    """
    print("\n[passive] Collecting archived URLs (no requests to target)")
    collected: list[str] = []

    for domain in domains:
        # ── gau: جمع من عدة مصادر أرشيفية ──
        if _have("gau"):
            urls = _run_tool(
                ["gau", "--subs", domain],
                f"gau ({domain})",
            )
            collected.extend(urls)
        else:
            print("[*] gau not installed, skipping")

        # ── waybackurls: جمع من أرشيف الويب ──
        if _have("waybackurls"):
            urls = _run_tool(
                ["waybackurls", domain],
                f"waybackurls ({domain})",
            )
            collected.extend(urls)
        else:
            print("[*] waybackurls not installed, skipping")

    return collected


# ── المرحلة النشطة: زحف ──────────────────────────────────────

def _active(live_urls: list[str], rate: int, conc: int) -> list[str]:
    """
    زحف نشط على المواقع الحية باستخدام katana
    يحترم حدود السرعة والتزامن من الإعدادات
    """
    print("\n[active] Crawling live hosts (rate-limited)")

    if not _have("katana"):
        print("[!] katana not installed, skipping active crawl")
        return []

    if not live_urls:
        print("[*] No live URLs to crawl, skipping")
        return []

    collected: list[str] = []

    for url in live_urls:
        urls = _run_tool(
            [
                "katana",
                "-u", url,
                "-d", "2",          # عمق الزحف
                "-jc",              # تحليل ملفات JS
                "-rl", str(rate),   # حد السرعة (طلب/ثانية)
                "-c", str(conc),    # التزامن
                "-silent",
            ],
            f"katana ({url})",
        )
        collected.extend(urls)

    return collected


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(live_urls: list[str], output_dir: str, config: dict) -> list[str]:
    """
    تشغيل اكتشاف الروابط على مرحلتين:
    1) سلبي — أرشيفات (gau, waybackurls) بدون طلبات للهدف
    2) نشط — زحف (katana) مع حدود السرعة
    يحفظ جميع الروابط في urls.txt والروابط ذات المعاملات في params.txt
    """
    print("[*] Starting URL discovery")

    # استخراج أسماء النطاقات من الروابط الحية لتمريرها للأدوات السلبية
    domains: list[str] = []
    for url in live_urls:
        # إزالة البروتوكول واستخراج اسم النطاق فقط
        host = url.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
        if host and host not in domains:
            domains.append(host)

    # قراءة إعدادات السرعة من ملف الإعدادات
    rate = config.get("rate_limit", 5)
    conc = config.get("concurrency", 3)

    all_urls: set[str] = set()

    # ── المرحلة 1: سلبي ──
    passive_urls = _passive(domains)
    all_urls.update(passive_urls)
    print(f"[+] Passive phase collected {len(passive_urls)} URLs "
          f"({len(all_urls)} unique so far)")

    # ── المرحلة 2: نشط ──
    active_urls = _active(live_urls, rate, conc)
    all_urls.update(active_urls)
    print(f"[+] Active phase collected {len(active_urls)} URLs "
          f"({len(all_urls)} unique total)")

    # ── إزالة التكرار والترتيب ──
    results = sorted(all_urls)

    # ── استخراج الروابط ذات المعاملات (تحتوي على =) ──
    param_urls = [u for u in results if "=" in u]

    # ── حفظ النتائج ──
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    urls_file = out / "urls.txt"
    urls_file.write_text("\n".join(results) + "\n" if results else "")

    params_file = out / "params.txt"
    params_file.write_text("\n".join(param_urls) + "\n" if param_urls else "")

    print(f"\n[+] {len(results)} unique URLs saved to {urls_file}")
    print(f"[+] {len(param_urls)} parameterized URLs saved to {params_file}")

    return results
