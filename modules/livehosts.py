"""
krecon :: livehosts
فحص النطاقات الفرعية لمعرفة أيها حي، مع بصمة التقنيات المستخدمة
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.request
import urllib.error
import ssl
from html.parser import HTMLParser
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


class _TitleParser(HTMLParser):
    """محلل بسيط لاستخراج عنوان الصفحة من HTML"""

    def __init__(self) -> None:
        super().__init__()
        self._in_title = False
        self.title: str = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def _extract_title(body: str) -> str:
    """استخراج محتوى وسم <title> من نص HTML"""
    try:
        parser = _TitleParser()
        parser.feed(body)
        return parser.title.strip()
    except Exception:
        return ""


# ── فحص عبر httpx ────────────────────────────────────────────

def _run_httpx(
    subdomains: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    تشغيل httpx على قائمة النطاقات الفرعية
    يعيد قائمة من القواميس تحتوي على معلومات كل مضيف حي
    """
    rate = config.get("rate_limit", 5)
    conc = config.get("concurrency", 3)

    # تجهيز ملف الإدخال المؤقت
    in_path = Path(output_dir) / ".httpx_input.txt"
    in_path.write_text("\n".join(subdomains) + "\n")

    cmd = [
        "httpx",
        "-silent",
        "-sc",           # رمز الحالة
        "-title",        # عنوان الصفحة
        "-tech-detect",  # كشف التقنيات
        "-cl",           # طول المحتوى
        "-rl", str(rate),
        "-threads", str(conc),
        "-json",         # إخراج بصيغة JSON لسهولة المعالجة
        "-l", str(in_path),
    ]

    print(f"[*] Running httpx ({len(subdomains)} targets, rate={rate}/s, threads={conc}) ...")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,  # عشر دقائق كحد أقصى
        )
    except subprocess.TimeoutExpired:
        print("[!] httpx timed out after 10 minutes")
        return []
    except Exception as exc:
        print(f"[!] httpx error: {exc}")
        return []
    finally:
        # حذف ملف الإدخال المؤقت
        in_path.unlink(missing_ok=True)

    results: list[dict] = []
    raw_lines: list[str] = []

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue

        raw_lines.append(line)

        # تحليل سطر JSON من httpx
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = obj.get("url", "")
        status = obj.get("status_code", obj.get("status-code", 0))
        title = obj.get("title", "")
        tech = obj.get("tech", obj.get("technologies", []))
        cl = obj.get("content_length", obj.get("content-length", 0))

        # التأكد من أن tech دائما قائمة
        if isinstance(tech, str):
            tech = [t.strip() for t in tech.split(",") if t.strip()]

        results.append({
            "url": url,
            "status_code": int(status) if status else 0,
            "title": title,
            "tech": tech if isinstance(tech, list) else [],
            "content_length": int(cl) if cl else 0,
        })

    # حفظ المخرجات الكاملة بصيغة httpx الأصلية
    raw_path = Path(output_dir) / "live.txt"
    raw_path.write_text("\n".join(raw_lines) + "\n" if raw_lines else "")

    return results


# ── الاحتياط: urllib ─────────────────────────────────────────

def _probe_urllib(
    subdomains: list[str],
    config: dict,
) -> list[dict]:
    """
    فحص يدوي باستخدام urllib عندما لا تكون httpx متاحة
    يرسل طلب HEAD لكل نطاق على HTTPS ثم HTTP
    """
    timeout = config.get("timeout", 15)
    delay_ms = config.get("delay_ms", 300)
    delay_sec = delay_ms / 1000.0

    # تجاهل أخطاء الشهادة للفحص فقط
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    results: list[dict] = []
    total = len(subdomains)

    print(f"[*] Probing {total} targets with urllib (timeout={timeout}s) ...")

    for idx, sub in enumerate(subdomains, 1):
        if idx % 25 == 0 or idx == total:
            print(f"[*] Progress: {idx}/{total}")

        # محاولة HTTPS أولا ثم HTTP
        for scheme in ("https", "http"):
            url = f"{scheme}://{sub}"
            try:
                req = urllib.request.Request(url, method="HEAD")
                req.add_header("User-Agent", "krecon/1.0")
                resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
                status = resp.status
                cl = int(resp.headers.get("Content-Length", 0))

                # محاولة جلب العنوان عبر GET إذا نجح HEAD
                title = ""
                try:
                    get_req = urllib.request.Request(url, method="GET")
                    get_req.add_header("User-Agent", "krecon/1.0")
                    get_resp = urllib.request.urlopen(
                        get_req, timeout=timeout, context=ctx,
                    )
                    body = get_resp.read(65536).decode("utf-8", errors="replace")
                    title = _extract_title(body)
                    if not cl:
                        cl = len(body)
                except Exception:
                    pass

                results.append({
                    "url": url,
                    "status_code": status,
                    "title": title,
                    "tech": [],  # لا يمكن كشف التقنيات بدون httpx
                    "content_length": cl,
                })

                # وجدنا المضيف حيا على هذا البروتوكول، ننتقل للتالي
                break

            except urllib.error.HTTPError as exc:
                # المضيف رد لكن بخطأ — يعتبر حيا
                results.append({
                    "url": url,
                    "status_code": exc.code,
                    "title": "",
                    "tech": [],
                    "content_length": 0,
                })
                break

            except (urllib.error.URLError, OSError, TimeoutError):
                # فشل الاتصال، نجرب البروتوكول التالي
                continue

        # تأخير بين الطلبات لتجنب الحظر
        if delay_sec > 0 and idx < total:
            import time
            time.sleep(delay_sec)

    return results


# ── تحليل التحذيرات ──────────────────────────────────────────

def _check_warnings(results: list[dict]) -> None:
    """فحص الردود بحثا عن علامات تدل على حظر أو تحديد معدل"""
    count_403 = sum(1 for r in results if r["status_code"] == 403)
    count_429 = sum(1 for r in results if r["status_code"] == 429)

    if count_429 > 0:
        print(
            f"[!] WARNING: {count_429} hosts returned 429 (Too Many Requests) "
            f"— you are being rate-limited. Consider lowering rate_limit/concurrency."
        )

    if count_403 > 3:
        print(
            f"[!] WARNING: {count_403} hosts returned 403 (Forbidden) "
            f"— possible WAF or IP-based blocking."
        )


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(
    subdomains: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    فحص قائمة النطاقات الفرعية لمعرفة أيها حي وجمع بصماتها
    يستخدم httpx إن وجد، وإلا يرجع إلى urllib
    يحفظ النتائج في output_dir ويعيد قائمة القواميس
    """
    if not subdomains:
        print("[*] No subdomains to probe, skipping live host detection")
        return []

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    print(f"[*] Starting live host detection for {len(subdomains)} subdomains")

    # ── اختيار الأداة ──
    if _have("httpx"):
        results = _run_httpx(subdomains, output_dir, config)
    else:
        print("[*] httpx not found in PATH, falling back to Python urllib")
        results = _probe_urllib(subdomains, config)

        # حفظ المخرجات بصيغة نصية حتى مع urllib
        raw_lines = []
        for r in results:
            tech_str = f" [{','.join(r['tech'])}]" if r["tech"] else ""
            raw_lines.append(
                f"{r['url']} [{r['status_code']}] "
                f"[{r['title']}]{tech_str} [{r['content_length']}]"
            )
        raw_path = out / "live.txt"
        raw_path.write_text("\n".join(raw_lines) + "\n" if raw_lines else "")

    # ── حفظ قائمة الروابط فقط ──
    urls = [r["url"] for r in results if r["url"]]
    urls_path = out / "live_urls.txt"
    urls_path.write_text("\n".join(urls) + "\n" if urls else "")

    # ── تنبيهات الحظر ──
    _check_warnings(results)

    # ── ملخص ──
    alive = len(results)
    print(f"[+] {alive} live hosts detected out of {len(subdomains)} subdomains")
    if alive:
        print(f"[+] Full output saved to {out / 'live.txt'}")
        print(f"[+] URL list saved to {urls_path}")

    # ── عرض سريع للنتائج ──
    for r in results:
        tech_str = f" [{', '.join(r['tech'])}]" if r["tech"] else ""
        status = r["status_code"]
        marker = "[!]" if status in (403, 429, 500, 502, 503) else "[+]"
        print(f"  {marker} {r['url']}  [{status}] {r['title']}{tech_str}")

    return results
