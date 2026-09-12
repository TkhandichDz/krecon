"""
krecon :: classifier
تصنيف الروابط المكتشفة حسب نوع الثغرة باستخدام أنماط gf
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


# ── أنماط التراجع (إذا لم يكن gf مثبتا) ───────────────────

# كل نمط يطابق الروابط التي تحتوي على معاملات مرتبطة بنوع الثغرة
_FALLBACK_PATTERNS: dict[str, re.Pattern] = {
    "idor": re.compile(
        r"[?&](?:id|user_id|order_id|account_id|ref|uuid|customer_id|profile_id)=",
        re.IGNORECASE,
    ),
    "ssrf": re.compile(
        r"[?&](?:url|redirect|next|dest|uri|path|proxy|fetch)=",
        re.IGNORECASE,
    ),
    "sqli": re.compile(
        r"[?&](?:id|select|query|search|order|sort|column)=",
        re.IGNORECASE,
    ),
    "xss": re.compile(
        r"[?&](?:q|search|query|msg|error|name|value|input)=",
        re.IGNORECASE,
    ),
    "redirect": re.compile(
        r"[?&](?:url|redirect|next|return|rurl|goto|link|forward)=",
        re.IGNORECASE,
    ),
    "lfi": re.compile(
        r"[?&](?:file|page|path|include|dir|document|template)=",
        re.IGNORECASE,
    ),
    "ssti": re.compile(
        r"[?&](?:name|template|preview|render|content|message|text)=",
        re.IGNORECASE,
    ),
    "interestingparams": re.compile(
        r"[?&](?:debug|admin|test|secret|token|key|api_key|callback|config|env)=",
        re.IGNORECASE,
    ),
}

# الأنماط المطلوبة بالترتيب
_PATTERNS = [
    "idor", "ssrf", "sqli", "xss",
    "ssti", "redirect", "lfi", "interestingparams",
]

# ── فلتر الملفّات الثابتة (تُستبعد قبل التصنيف) ──────────
# هذه ملفّات ثابتة لا تحوي parameters حقيقيّة قابلة للحقن
# مثال: script.js?id=abc هو cache buster وليس parameter حقيقي
_STATIC_EXTENSIONS = re.compile(
    r'\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|otf|mp4|mp3|webp|avif|map|webm)(\?|$)',
    re.IGNORECASE,
)

# امتدادات يجب أن تبقى (صفحات ديناميكيّة حتّى لو فيها امتداد)
_DYNAMIC_EXTENSIONS = re.compile(
    r'\.(php|asp|aspx|jsp|do|action|cgi|pl|py|rb)(\?|$)',
    re.IGNORECASE,
)

def _filter_static(urls: list[str]) -> list[str]:
    """
    استبعاد الملفّات الثابتة من التصنيف
    مثال: livewire.min.js?id=42cd7fd5 → مستبعد (JS ثابت)
    مثال: page.php?id=5 → يبقى (صفحة ديناميكيّة)
    """
    filtered = []
    removed = 0
    for url in urls:
        # إن كان امتداد ديناميكي → يبقى دائمًا
        if _DYNAMIC_EXTENSIONS.search(url):
            filtered.append(url)
        # إن كان امتداد ثابت → يُستبعد
        elif _STATIC_EXTENSIONS.search(url.split('?')[0]):
            removed += 1
        # بلا امتداد أو امتداد غير معروف → يبقى
        else:
            filtered.append(url)
    if removed > 0:
        print(f"[*] Filtered {removed} static files (js/css/img) from classification")
    return filtered


# ── تصنيف عبر gf ────────────────────────────────────────────

def _classify_gf(urls: list[str], pattern: str) -> list[str]:
    """
    تمرير الروابط إلى gf عبر stdin لتصنيفها حسب النمط
    يعيد الروابط المطابقة فقط
    """
    try:
        proc = subprocess.run(
            ["gf", pattern],
            input="\n".join(urls),
            capture_output=True,
            text=True,
            timeout=60,
        )
        return [
            line.strip()
            for line in proc.stdout.splitlines()
            if line.strip()
        ]
    except subprocess.TimeoutExpired:
        print(f"[!] gf {pattern} timed out, skipping")
        return []
    except Exception as exc:
        print(f"[!] gf {pattern} error: {exc}")
        return []


# ── تصنيف بالتعبيرات النظامية (بديل) ────────────────────────

def _classify_regex(urls: list[str], pattern: str) -> list[str]:
    """
    تطبيق التعبير النظامي المناسب على الروابط كبديل لـ gf
    يستخدم عندما لا يكون gf مثبتا
    """
    regex = _FALLBACK_PATTERNS.get(pattern)
    if regex is None:
        return []
    return [url for url in urls if regex.search(url)]


# ── طباعة جدول النتائج ──────────────────────────────────────

def _print_summary(results: dict[str, list[str]], method: str) -> None:
    """طباعة ملخص بعدد التطابقات لكل نمط"""
    print(f"\n{'=' * 45}")
    print(f"  URL Classification Summary ({method})")
    print(f"{'=' * 45}")
    print(f"  {'Pattern':<20} {'Matches':>8}")
    print(f"  {'-' * 20} {'-' * 8}")

    total = 0
    for pattern in _PATTERNS:
        count = len(results.get(pattern, []))
        marker = "*" if count > 0 else " "
        print(f" {marker} {pattern:<20} {count:>8}")
        total += count

    print(f"  {'-' * 20} {'-' * 8}")
    print(f"  {'TOTAL':<20} {total:>8}")
    print(f"{'=' * 45}")


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(urls: list[str], output_dir: str, config: dict) -> dict[str, list[str]]:
    """
    تصنيف الروابط حسب نوع الثغرة المحتملة
    يستخدم gf إذا كان مثبتا، وإلا يتراجع إلى التعبيرات النظامية
    يحفظ كل فئة في ملف منفصل تحت مجلد gf/
    يعيد قاموسا يربط اسم النمط بقائمة الروابط المطابقة
    """
    if not urls:
        print("[*] No URLs to classify")
        return {}

    # استبعاد الملفّات الثابتة قبل التصنيف (JS/CSS/images)
    urls = _filter_static(urls)

    if not urls:
        print("[*] No dynamic URLs to classify after filtering")
        return {}

    print(f"[*] Classifying {len(urls)} URLs by vulnerability pattern")

    # تحديد طريقة التصنيف: gf أو التعبيرات النظامية
    use_gf = _have("gf")
    if use_gf:
        method = "gf"
        print("[+] Using gf patterns")
    else:
        method = "regex"
        print("[*] gf not installed, falling back to regex matching")

    # ── تشغيل التصنيف لكل نمط ──
    results: dict[str, list[str]] = {}

    for pattern in _PATTERNS:
        if use_gf:
            matches = _classify_gf(urls, pattern)
        else:
            matches = _classify_regex(urls, pattern)

        # إزالة التكرار مع الحفاظ على الترتيب
        seen: set[str] = set()
        unique: list[str] = []
        for url in matches:
            if url not in seen:
                seen.add(url)
                unique.append(url)

        if unique:
            results[pattern] = unique

    # ── حفظ النتائج في ملفات ──
    gf_dir = Path(output_dir) / "gf"
    gf_dir.mkdir(parents=True, exist_ok=True)

    saved = 0
    for pattern, matched_urls in results.items():
        # إنشاء ملف فقط إذا وجدت تطابقات
        outfile = gf_dir / f"{pattern}.txt"
        outfile.write_text("\n".join(matched_urls) + "\n")
        saved += 1

    print(f"[+] Saved {saved} pattern files to {gf_dir}")

    # ── طباعة الملخص ──
    _print_summary(results, method)

    return results
