"""
krecon :: fuzzer
فحص المجلدات والملفات المخفية على المضيفات الحية باستخدام ffuf أو urllib كاحتياط
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import string
import subprocess
import ssl
import time
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import urlparse


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


# ── مسارات القوائم الافتراضية ────────────────────────────────

_DEFAULT_WORDLIST_DIR = (
    "/mnt/c/Users/virus/OneDrive/Desktop/0xweb/wordlist/Discovery/Web-Content"
)

# ترتيب الأولوية: الأصغر أولا لتجنب الفحوصات الطويلة
_WORDLIST_NAMES = [
    "common.txt",
    "raft-medium-directories.txt",
    "raft-small-directories.txt",
]


def _find_wordlist(config: dict) -> str | None:
    """
    البحث عن ملف قائمة كلمات صالح
    يتحقق أولا من الإعدادات ثم من المسارات الافتراضية
    """
    # مسار صريح من الإعدادات
    explicit = config.get("wordlist")
    if explicit and os.path.isfile(explicit):
        return explicit

    # مجلد القوائم من الإعدادات أو الافتراضي
    wl_dir = config.get("wordlist_dir", _DEFAULT_WORDLIST_DIR)

    for name in _WORDLIST_NAMES:
        path = os.path.join(wl_dir, name)
        if os.path.isfile(path):
            return path

    return None


# ── كشف صفحات catch-all ─────────────────────────────────────

def _random_path() -> str:
    """توليد مسار عشوائي لا يحتمل وجوده على الخادم"""
    return "krecon_" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))


def _detect_catchall_ffuf(base_url: str, config: dict) -> int | None:
    """
    إرسال 3 مسارات عشوائية لكشف حجم الرد الافتراضي (catch-all)
    إذا كانت الأحجام الثلاثة متطابقة فهي صفحة catch-all
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    proxy_url = config.get("_proxy_url")
    sizes: list[int] = []

    for _ in range(3):
        rand_path = _random_path()
        url = f"{base_url.rstrip('/')}/{rand_path}"
        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "krecon/1.0")

            # إعداد البروكسي إن وجد
            if proxy_url:
                handler = urllib.request.ProxyHandler({
                    "http": proxy_url,
                    "https": proxy_url,
                })
                opener = urllib.request.build_opener(
                    handler,
                    urllib.request.HTTPSHandler(context=ctx),
                )
            else:
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=ctx),
                )

            resp = opener.open(req, timeout=10)
            body = resp.read()
            sizes.append(len(body))
        except urllib.error.HTTPError as exc:
            # ردود 404 الصريحة ليست catch-all
            if exc.code == 404:
                return None
            try:
                body = exc.read()
                sizes.append(len(body))
            except Exception:
                sizes.append(0)
        except Exception:
            # فشل الاتصال — لا نستطيع كشف catch-all
            return None

    # إذا كانت كل الأحجام متطابقة وغير صفرية فهي catch-all
    if len(sizes) == 3 and sizes[0] == sizes[1] == sizes[2] and sizes[0] > 0:
        return sizes[0]

    return None


# ── مؤشرات حالة الاستجابة ────────────────────────────────────

def _status_icon(status: int) -> str:
    """إرجاع رمز مناسب لرمز حالة HTTP"""
    if status == 200:
        return "✅"       # ✅
    elif status in (301, 302):
        return "➡️"  # ➡️
    elif status == 403:
        return "\U0001f512"    # 🔒
    return "❓"            # ❓


# ── الفحص عبر ffuf ──────────────────────────────────────────

def _run_ffuf(
    base_url: str,
    wordlist: str,
    output_file: str,
    config: dict,
    catchall_size: int | None,
) -> list[dict]:
    """
    تشغيل ffuf على مضيف واحد مع تصفية ذكية
    يحفظ النتائج بصيغة JSON ويعيد قائمة النتائج
    """
    rate = config.get("rate_limit", 5)
    conc = config.get("concurrency", 3)
    extensions = config.get("fuzz_extensions", "php,html,json,txt,bak")

    cmd = [
        "ffuf",
        "-u", f"{base_url.rstrip('/')}/FUZZ",
        "-w", wordlist,
        "-mc", "200,301,302,403",
        "-fc", "404",
        "-rate", str(rate),
        "-t", str(conc),
        "-e", f".{extensions}" if not extensions.startswith(".") else extensions,
        "-json",
        "-s",
    ]

    # تصفية حجم catch-all إن وجد
    if catchall_size is not None:
        cmd.extend(["-fs", str(catchall_size)])

    # إضافة البروكسي إن وجد
    proxy_url = config.get("_proxy_url")
    if proxy_url:
        cmd.extend(["-x", proxy_url])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,  # عشر دقائق كحد أقصى لكل مضيف
        )
    except subprocess.TimeoutExpired:
        print(f"    [!] ffuf timed out for {base_url}")
        return []
    except Exception as exc:
        print(f"    [!] ffuf error for {base_url}: {exc}")
        return []

    # تحليل المخرجات — كل سطر كائن JSON مستقل
    results: list[dict] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        # ffuf يغلف النتائج أحيانا في حقل results
        entries = obj.get("results", [obj]) if "results" in obj else [obj]
        for entry in entries:
            # استخراج الحقول من بنية ffuf
            input_data = entry.get("input", {})
            fuzz_word = input_data.get("FUZZ", entry.get("input", ""))
            status = entry.get("status", 0)
            length = entry.get("length", entry.get("content-length", 0))
            redirect = entry.get("redirectlocation", entry.get("redirect", ""))
            result_url = entry.get("url", f"{base_url.rstrip('/')}/{fuzz_word}")

            if status == 0:
                continue

            results.append({
                "url": base_url,
                "path": f"/{fuzz_word}" if isinstance(fuzz_word, str) else str(fuzz_word),
                "status": int(status),
                "size": int(length),
                "redirect": redirect or "",
            })

    # حفظ النتائج الخام في ملف
    if results:
        Path(output_file).parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

    return results


# ── الاحتياط: urllib ─────────────────────────────────────────

def _fallback_urllib(
    base_url: str,
    wordlist: str,
    output_file: str,
    config: dict,
    catchall_size: int | None,
) -> list[dict]:
    """
    فحص يدوي باستخدام urllib عندما لا تكون ffuf متاحة
    يفحص أول 100 مسار فقط لتجنب البطء الشديد
    """
    # قراءة أول 100 كلمة من القائمة
    paths: list[str] = []
    try:
        with open(wordlist) as f:
            for line in f:
                word = line.strip()
                if word and not word.startswith("#"):
                    paths.append(word)
                    if len(paths) >= 100:
                        break
    except Exception as exc:
        print(f"    [!] Cannot read wordlist: {exc}")
        return []

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    proxy_url = config.get("_proxy_url")
    timeout = config.get("timeout", 10)
    delay_ms = config.get("delay_ms", 300)
    delay_sec = delay_ms / 1000.0

    results: list[dict] = []
    total = len(paths)

    for idx, word in enumerate(paths, 1):
        url = f"{base_url.rstrip('/')}/{word}"

        if idx % 25 == 0 or idx == total:
            print(f"    [*] Progress: {idx}/{total}")

        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "krecon/1.0")

            # إعداد البروكسي إن وجد
            if proxy_url:
                handler = urllib.request.ProxyHandler({
                    "http": proxy_url,
                    "https": proxy_url,
                })
                opener = urllib.request.build_opener(
                    handler,
                    urllib.request.HTTPSHandler(context=ctx),
                )
            else:
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=ctx),
                )

            resp = opener.open(req, timeout=timeout)
            status = resp.status
            body = resp.read()
            size = len(body)
            redirect = resp.url if resp.url != url else ""

            # تجاهل الردود المطابقة لحجم catch-all
            if catchall_size is not None and size == catchall_size:
                continue

            # قبول فقط الحالات المهمة
            if status in (200, 301, 302, 403):
                results.append({
                    "url": base_url,
                    "path": f"/{word}",
                    "status": status,
                    "size": size,
                    "redirect": redirect,
                })

        except urllib.error.HTTPError as exc:
            # 403 مهم — قد يخفي لوحة إدارة
            if exc.code == 403:
                results.append({
                    "url": base_url,
                    "path": f"/{word}",
                    "status": 403,
                    "size": 0,
                    "redirect": "",
                })
            # تجاهل 404 وغيرها
        except Exception:
            continue

        # تأخير بين الطلبات
        if delay_sec > 0 and idx < total:
            time.sleep(delay_sec)

    # حفظ النتائج في ملف
    if results:
        Path(output_file).parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

    return results


# ── تسمية آمنة لأسماء الملفات ────────────────────────────────

def _safe_filename(url: str) -> str:
    """تحويل الرابط إلى اسم ملف آمن"""
    parsed = urlparse(url)
    host = parsed.hostname or "unknown"
    port = parsed.port
    scheme = parsed.scheme or "https"

    # إضافة المنفذ فقط إذا كان غير افتراضي
    if port and not (scheme == "https" and port == 443) and not (scheme == "http" and port == 80):
        return f"{host}_{port}.json"
    return f"{host}.json"


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(live_urls: list[str], output_dir: str, config: dict) -> list[dict]:
    """
    فحص المجلدات والملفات المخفية على المضيفات الحية
    يستخدم ffuf إن وجد، وإلا يرجع إلى urllib (أول 100 مسار فقط)
    يحفظ النتائج في output_dir/fuzz/ ويعيد قائمة النتائج المجمعة
    """
    if not live_urls:
        print("[*] No live URLs to fuzz, skipping")
        return []

    # البحث عن قائمة الكلمات
    wordlist = _find_wordlist(config)
    if not wordlist:
        print("[!] No wordlist found — skipping directory fuzzing")
        print("    Set 'wordlist' or 'wordlist_dir' in config.yaml")
        return []

    print(f"[*] Starting directory/file fuzzing")
    print(f"[*] Wordlist: {wordlist}")

    use_ffuf = _have("ffuf")
    if use_ffuf:
        print("[*] Using ffuf for fuzzing")
    else:
        print("[*] ffuf not found, falling back to Python urllib (top 100 paths only)")

    # تحديد عدد المضيفات — أول 5 فقط لتجنب الفحوصات الطويلة
    max_hosts = config.get("fuzz_max_hosts", 5)
    targets = live_urls[:max_hosts]
    if len(live_urls) > max_hosts:
        print(f"[*] Limiting to first {max_hosts} hosts (of {len(live_urls)} total)")

    # إعداد مجلد المخرجات
    fuzz_dir = Path(output_dir) / "fuzz"
    fuzz_dir.mkdir(parents=True, exist_ok=True)

    all_results: list[dict] = []

    for idx, base_url in enumerate(targets, 1):
        print(f"\n[{idx}/{len(targets)}] Fuzzing {base_url}")

        # كشف صفحات catch-all قبل الفحص الفعلي
        print(f"    [*] Detecting catch-all responses ...")
        catchall_size = _detect_catchall_ffuf(base_url, config)
        if catchall_size is not None:
            print(f"    [*] Catch-all detected (size={catchall_size}), will filter")
        else:
            print(f"    [*] No catch-all detected")

        # تحديد ملف المخرجات لهذا المضيف
        host_file = str(fuzz_dir / _safe_filename(base_url))

        # تشغيل الفحص
        if use_ffuf:
            results = _run_ffuf(base_url, wordlist, host_file, config, catchall_size)
        else:
            results = _fallback_urllib(base_url, wordlist, host_file, config, catchall_size)

        # عرض النتائج لهذا المضيف
        if results:
            print(f"    [+] Found {len(results)} paths:")
            for r in results:
                icon = _status_icon(r["status"])
                redir = f" -> {r['redirect']}" if r["redirect"] else ""
                print(f"      {icon} [{r['status']}] {r['path']}  ({r['size']} bytes){redir}")
        else:
            print(f"    [-] No interesting paths found")

        all_results.extend(results)

    # حفظ ملخص النتائج المجمعة
    if all_results:
        findings_file = Path(output_dir) / "fuzz_findings.txt"
        lines: list[str] = []
        for r in all_results:
            redir = f" -> {r['redirect']}" if r["redirect"] else ""
            lines.append(
                f"[{r['status']}] {r['url']}{r['path']}  ({r['size']} bytes){redir}"
            )
        findings_file.write_text("\n".join(lines) + "\n")
        print(f"\n[+] {len(all_results)} total findings saved to {findings_file}")
    else:
        print("\n[-] No findings across all hosts")

    print(f"[+] Per-host results saved in {fuzz_dir}/")

    return all_results
