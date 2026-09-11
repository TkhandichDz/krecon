"""
krecon :: jsanalyzer
جلب وتحليل ملفات JavaScript لاستخراج نقاط الـ API والأسرار والروابط الداخلية
"""

from __future__ import annotations

import os
import re
import ssl
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import urlparse


# ── ثوابت ──────────────────────────────────────────────────────

# الحد الأقصى لحجم ملف JS (5 ميغابايت افتراضيا)
_DEFAULT_MAX_SIZE = 5 * 1024 * 1024

# الحد الأقصى لعدد الملفات الأساسية
_MAX_BASE_FILES = 20

# الحد الأقصى للملفات الإضافية (chunks)
_MAX_EXTRA_CHUNKS = 10

# مهلة الطلب بالثواني
_REQ_TIMEOUT = 15

# كلمات مفتاحية لتحديد أولوية الـ chunks
_PRIORITY_KEYWORDS = ("api", "auth", "user", "order", "account")


# ── أنماط الاستخراج (regex) ──────────────────────────────────

# مسارات API
_RE_API_PATH = re.compile(
    r"""(?:["'`])"""                       # بداية اقتباس
    r"""("""
    r"""/(?:api|v[1-4]|oauth|graphql|auth|admin|internal|webhook|ws)"""
    r"""(?:/[a-zA-Z0-9_\-{}.]+){0,8}"""   # أجزاء المسار اللاحقة
    r""")"""
    r"""(?:["'`])""",                      # نهاية اقتباس
    re.IGNORECASE,
)

# روابط كاملة
_RE_FULL_URL = re.compile(
    r"""https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+""",
    re.IGNORECASE,
)

# روابط داخلية / تطوير
_INTERNAL_MARKERS = re.compile(
    r"""https?://[^\s"'`]*"""
    r"""(?:internal|staging|dev\.|localhost|127\.0|\.local|preprod|\.test)"""
    r"""[^\s"'`]*""",
    re.IGNORECASE,
)

# أنماط الأسرار والمفاتيح
_RE_SECRETS = re.compile(
    r"""(?:"""
    r"""(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?key"""
    r"""|private[_-]?key|client[_-]?secret|client[_-]?id"""
    r"""|auth[_-]?token|bearer|password|passwd|pwd"""
    r"""|sentry[_-]?dsn|database[_-]?url|db[_-]?password"""
    r"""|aws[_-]?access|aws[_-]?secret|AKIA[A-Z0-9]{16}"""
    r"""|google[_-]?api|gcp[_-]?key|firebase[_-]?key"""
    r"""|stripe[_-]?(?:sk|pk|secret)|twilio[_-]?(?:sid|token)"""
    r"""|sendgrid[_-]?key|mailgun[_-]?key"""
    r"""|jwt[_-]?secret|encryption[_-]?key"""
    r""")"""
    r"""[\s]*[:=]\s*["'`]([^"'`\s]{6,})["'`]"""      # قيمة بين اقتباسات
    r"""|-----BEGIN\s(?:RSA|EC|DSA|OPENSSH)\sPRIVATE\sKEY-----"""  # مفتاح خاص
    r"""|AKIA[A-Z0-9]{16}"""                            # مفتاح AWS
    r""")""",
    re.IGNORECASE,
)

# أنماط IDOR
_RE_IDOR = re.compile(
    r"""(?:user|account|customer|order|invoice|profile|member|org)"""
    r"""[_-]?(?:id|Id|ID|uuid|ref|num)""",
    re.IGNORECASE,
)

# أنماط الصلاحيات والأدوار
_RE_ROLES = re.compile(
    r"""(?:is[_-]?admin|isAdmin|role|permission|privilege"""
    r"""|can[_-]?access|canAccess|authorized|authorization"""
    r"""|is[_-]?superuser|is[_-]?staff|access[_-]?level"""
    r"""|user[_-]?role|admin[_-]?flag)""",
    re.IGNORECASE,
)

# أنماط التصحيح والتطوير
_RE_DEBUG = re.compile(
    r"""(?:debug[_-]?mode|devtools|staging[_-]?mode|internal[_-]?only"""
    r"""|feature[_-]?flag|feature[_-]?toggle|canary|beta[_-]?feature"""
    r"""|test[_-]?mode|verbose[_-]?mode|enable[_-]?debug)""",
    re.IGNORECASE,
)

# أنماط GraphQL
_RE_GRAPHQL = re.compile(
    r"""(?:graphql|__schema|__typename"""
    r"""|query\s*\{|mutation\s*\{|subscription\s*\{"""
    r"""|IntrospectionQuery)""",
    re.IGNORECASE,
)

# روابط WebSocket
_RE_WEBSOCKET = re.compile(
    r"""wss?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+""",
    re.IGNORECASE,
)

# مراجع ملفات JS إضافية (chunks)
_RE_JS_REF = re.compile(
    r"""["'`]([a-zA-Z0-9_\-./]+\.js(?:\?[^"'`]*)?)["'`]""",
)


# ── مساعدات ──────────────────────────────────────────────────

def _build_opener(config: dict) -> urllib.request.OpenerDirector:
    """بناء opener مع User-Agent مخصص وتجاوز SSL"""
    handle = config.get("handle", "krecon")
    ua = f"Mozilla/5.0 (krecon/{handle})"

    # السماح بشهادات غير موثقة للمواقع الداخلية
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
    )
    opener.addheaders = [("User-Agent", ua)]
    return opener


def _fetch(url: str, opener: urllib.request.OpenerDirector,
           max_size: int, timeout: int) -> str | None:
    """جلب محتوى ملف JS واحد، مع التحقق من الحجم"""
    try:
        resp = opener.open(url, timeout=timeout)

        # التحقق من حجم الملف قبل القراءة
        content_length = resp.headers.get("Content-Length")
        if content_length and int(content_length) > max_size:
            print(f"[*] Skipping {url} (Content-Length {content_length} exceeds {max_size})")
            return None

        # قراءة الملف مع حد أقصى
        data = resp.read(max_size + 1)
        if len(data) > max_size:
            print(f"[*] Skipping {url} (body exceeds {max_size} bytes)")
            return None

        # محاولة فك الترميز
        for encoding in ("utf-8", "latin-1"):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", errors="replace")

    except urllib.error.HTTPError as exc:
        print(f"[*] HTTP {exc.code} fetching {url}")
        return None
    except urllib.error.URLError as exc:
        print(f"[*] URL error fetching {url}: {exc.reason}")
        return None
    except Exception as exc:
        print(f"[*] Error fetching {url}: {exc}")
        return None


def _is_js_url(url: str) -> bool:
    """التحقق مما إذا كان الرابط يشير إلى ملف JavaScript"""
    parsed = urlparse(url)
    path = parsed.path.lower().rstrip("/")
    # استبعاد ملفات JSON
    if path.endswith(".json"):
        return False
    return path.endswith(".js")


def _resolve_chunk_url(ref: str, base_urls: list[str]) -> str | None:
    """
    بناء رابط كامل لمرجع JS نسبي
    نستخدم أول رابط أساسي كقاعدة
    """
    if ref.startswith(("http://", "https://")):
        return ref

    if not base_urls:
        return None

    # استخراج القاعدة من أول رابط JS
    base = base_urls[0]
    parsed = urlparse(base)
    base_dir = parsed.path.rsplit("/", 1)[0] if "/" in parsed.path else ""

    if ref.startswith("/"):
        # مسار مطلق
        return f"{parsed.scheme}://{parsed.netloc}{ref}"
    else:
        # مسار نسبي
        return f"{parsed.scheme}://{parsed.netloc}{base_dir}/{ref}"


def _has_priority(name: str) -> bool:
    """التحقق مما إذا كان اسم الملف يحتوي على كلمة مفتاحية ذات أولوية"""
    lower = name.lower()
    return any(kw in lower for kw in _PRIORITY_KEYWORDS)


def _dedup(items: list[str]) -> list[str]:
    """إزالة التكرار مع الحفاظ على الترتيب"""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        normalized = item.strip()
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def _save_list(path: Path, items: list[str]) -> None:
    """حفظ قائمة في ملف نصي"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(items) + "\n" if items else "")


# ── الاستخراج الرئيسي ────────────────────────────────────────

def _extract_all(corpus: str, config: dict) -> dict:
    """
    تشغيل جميع أنماط الاستخراج على النص المجمع
    إرجاع قاموس بجميع النتائج
    """
    results: dict[str, list[str]] = {
        "endpoints": [],
        "full_urls": [],
        "internal_urls": [],
        "in_scope_urls": [],
        "secrets": [],
        "idor_patterns": [],
        "roles": [],
        "debug_refs": [],
        "graphql": [],
        "websockets": [],
    }

    # ── استخراج نقاط الـ API ──
    results["endpoints"] = _dedup(_RE_API_PATH.findall(corpus))

    # ── استخراج الروابط الكاملة ──
    raw_urls = _RE_FULL_URL.findall(corpus)
    # تنظيف الروابط من أحرف الإغلاق الزائدة
    cleaned_urls: list[str] = []
    for u in raw_urls:
        u = u.rstrip("\"'`);,}>]")
        if len(u) > 10:
            cleaned_urls.append(u)
    results["full_urls"] = _dedup(cleaned_urls)

    # ── استخراج الروابط الداخلية ──
    internal = _INTERNAL_MARKERS.findall(corpus)
    results["internal_urls"] = _dedup(
        [u.rstrip("\"'`);,}>]") for u in internal]
    )

    # ── تصفية الروابط حسب النطاق المستهدف ──
    scope_hosts = config.get("scope_hosts", [])
    if scope_hosts:
        in_scope: list[str] = []
        for u in results["full_urls"]:
            try:
                host = urlparse(u).hostname or ""
                if any(host.endswith(sh) for sh in scope_hosts):
                    in_scope.append(u)
            except Exception:
                continue
        results["in_scope_urls"] = _dedup(in_scope)

    # ── استخراج الأسرار ──
    secret_matches = _RE_SECRETS.findall(corpus)
    # تصفية النتائج الفارغة والقيم الافتراضية الشائعة
    skip_values = {
        "undefined", "null", "true", "false", "none", "",
        "your_api_key", "your_secret", "xxxxxx", "******",
        "CHANGE_ME", "TODO", "placeholder", "example",
    }
    secrets_clean: list[str] = []
    for match in secret_matches:
        val = match.strip() if isinstance(match, str) else str(match).strip()
        if val and val.lower() not in skip_values:
            # إعادة البحث للحصول على السياق الكامل (المفتاح=القيمة)
            secrets_clean.append(val)
    results["secrets"] = _dedup(secrets_clean)

    # إضافة الأسرار مع سياقها الكامل
    context_secrets: list[str] = []
    for m in re.finditer(
        r"""((?:api[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key"""
        r"""|client[_-]?secret|auth[_-]?token|password|jwt[_-]?secret"""
        r"""|aws[_-]?(?:access|secret)|database[_-]?url|sentry[_-]?dsn"""
        r"""|stripe[_-]?(?:sk|pk))[\s]*[:=]\s*["'`][^"'`\s]{6,}["'`])""",
        corpus, re.IGNORECASE,
    ):
        context_secrets.append(m.group(1).strip())
    if context_secrets:
        results["secrets"] = _dedup(context_secrets + results["secrets"])

    # ── أنماط IDOR ──
    results["idor_patterns"] = _dedup(_RE_IDOR.findall(corpus))

    # ── أنماط الصلاحيات ──
    results["roles"] = _dedup(_RE_ROLES.findall(corpus))

    # ── مراجع التصحيح ──
    results["debug_refs"] = _dedup(_RE_DEBUG.findall(corpus))

    # ── أنماط GraphQL ──
    results["graphql"] = _dedup(_RE_GRAPHQL.findall(corpus))

    # ── روابط WebSocket ──
    ws_raw = _RE_WEBSOCKET.findall(corpus)
    results["websockets"] = _dedup(
        [w.rstrip("\"'`);,}>]") for w in ws_raw]
    )

    return results


# ── النقطة الرئيسية ──────────────────────────────────────────

def run(urls: list[str], output_dir: str, config: dict) -> dict:
    """
    تحليل ملفات JavaScript المستخرجة من قائمة الروابط
    الخطوات: تصفية → جلب → بحث عن chunks → استخراج → حفظ
    """
    print("[*] Starting JS analysis ...")

    # ── إعدادات من config ──
    js_config = config.get("js_analyzer", {})
    max_size = js_config.get("max_file_size", _DEFAULT_MAX_SIZE)
    fetch_chunks = js_config.get("fetch_chunks", True)
    max_chunks = js_config.get("max_chunks", _MAX_EXTRA_CHUNKS)
    timeout = config.get("timeout", _REQ_TIMEOUT)

    opener = _build_opener(config)

    # ── الخطوة 1: تصفية روابط JS ──
    js_urls = _dedup([u for u in urls if _is_js_url(u)])
    print(f"[+] Found {len(js_urls)} JS file URLs from input list")

    if not js_urls:
        print("[*] No JS files found in URL list, nothing to analyze")
        return {
            "endpoints": [],
            "secrets": [],
            "internal_urls": [],
            "in_scope_urls": [],
            "js_files": [],
            "findings": {},
        }

    # ── الخطوة 2: جلب الملفات الأساسية ──
    # تقييد العدد الأقصى
    fetch_list = js_urls[:_MAX_BASE_FILES]
    if len(js_urls) > _MAX_BASE_FILES:
        print(f"[*] Capping base JS files at {_MAX_BASE_FILES} (total: {len(js_urls)})")

    corpus_parts: list[str] = []
    fetched_urls: list[str] = []
    fetched_set: set[str] = set()

    for url in fetch_list:
        content = _fetch(url, opener, max_size, timeout)
        if content:
            corpus_parts.append(content)
            fetched_urls.append(url)
            fetched_set.add(url)

    print(f"[+] Successfully fetched {len(fetched_urls)}/{len(fetch_list)} JS files")

    # ── الخطوة 3: تجميع النص ──
    corpus = "\n".join(corpus_parts)

    if not corpus.strip():
        print("[*] All JS files were empty or failed to fetch")
        return {
            "endpoints": [],
            "secrets": [],
            "internal_urls": [],
            "in_scope_urls": [],
            "js_files": fetched_urls,
            "findings": {},
        }

    # ── الخطوة 4: البحث عن ملفات JS إضافية (chunks) ──
    if fetch_chunks:
        chunk_refs = _RE_JS_REF.findall(corpus)
        # بناء الروابط الكاملة وإزالة المكرر
        candidate_chunks: list[str] = []
        for ref in chunk_refs:
            # تجاهل المراجع القصيرة جدا أو التي تحتوي على بروتوكولات غريبة
            if len(ref) < 4 or ref.startswith("data:"):
                continue
            full = _resolve_chunk_url(ref, fetched_urls)
            if full and full not in fetched_set:
                candidate_chunks.append(full)

        candidate_chunks = _dedup(candidate_chunks)

        # ترتيب حسب الأولوية: ملفات تحتوي كلمات API/auth/user أولا
        priority = [c for c in candidate_chunks if _has_priority(c)]
        others = [c for c in candidate_chunks if not _has_priority(c)]
        sorted_chunks = (priority + others)[:max_chunks]

        if sorted_chunks:
            print(f"[*] Fetching {len(sorted_chunks)} additional JS chunks ...")
            extra_count = 0
            for chunk_url in sorted_chunks:
                content = _fetch(chunk_url, opener, max_size, timeout)
                if content:
                    corpus += "\n" + content
                    fetched_urls.append(chunk_url)
                    fetched_set.add(chunk_url)
                    extra_count += 1
            print(f"[+] Fetched {extra_count} additional chunks")

    # ── الخطوة 5: تشغيل الاستخراج ──
    print("[*] Running regex extractions on JS corpus ...")
    extracted = _extract_all(corpus, config)

    # ── الخطوة 6: حفظ النتائج ──
    out = Path(output_dir) / "js_analysis"
    out.mkdir(parents=True, exist_ok=True)

    _save_list(out / "js_files.txt", fetched_urls)
    _save_list(out / "api_endpoints.txt", extracted["endpoints"])
    _save_list(out / "all_urls.txt", extracted["full_urls"])
    _save_list(out / "internal_urls.txt", extracted["internal_urls"])
    _save_list(out / "in_scope_urls.txt", extracted["in_scope_urls"])
    _save_list(out / "secrets.txt", extracted["secrets"])
    _save_list(out / "websockets.txt", extracted["websockets"])

    # ── ملخص النتائج ──
    findings = {
        "api_endpoints": len(extracted["endpoints"]),
        "full_urls": len(extracted["full_urls"]),
        "internal_urls": len(extracted["internal_urls"]),
        "in_scope_urls": len(extracted["in_scope_urls"]),
        "secrets": len(extracted["secrets"]),
        "idor_patterns": len(extracted["idor_patterns"]),
        "role_references": len(extracted["roles"]),
        "debug_references": len(extracted["debug_refs"]),
        "graphql_references": len(extracted["graphql"]),
        "websockets": len(extracted["websockets"]),
    }

    # حفظ ملخص النتائج
    summary_lines = [
        "JS Analysis Summary",
        "=" * 40,
        f"JS files analyzed:     {len(fetched_urls)}",
        f"Corpus size:           {len(corpus):,} bytes",
        "",
    ]
    for label, count in findings.items():
        tag = "[!]" if count > 0 and label in ("secrets", "internal_urls") else "[+]"
        summary_lines.append(f"  {tag} {label}: {count}")

    # إضافة تفاصيل الأنماط المهمة إذا وجدت
    if extracted["idor_patterns"]:
        summary_lines.append("")
        summary_lines.append("IDOR patterns found:")
        for p in extracted["idor_patterns"][:20]:
            summary_lines.append(f"  - {p}")

    if extracted["roles"]:
        summary_lines.append("")
        summary_lines.append("Role/permission references:")
        for r in extracted["roles"][:20]:
            summary_lines.append(f"  - {r}")

    if extracted["debug_refs"]:
        summary_lines.append("")
        summary_lines.append("Debug/dev references:")
        for d in extracted["debug_refs"][:20]:
            summary_lines.append(f"  - {d}")

    if extracted["graphql"]:
        summary_lines.append("")
        summary_lines.append("GraphQL references:")
        for g in extracted["graphql"][:10]:
            summary_lines.append(f"  - {g}")

    _save_list(out / "findings_summary.txt", summary_lines)

    # ── طباعة الملخص ──
    print("")
    print("=" * 50)
    print("  JS Analysis Complete")
    print("=" * 50)
    print(f"  Files analyzed:      {len(fetched_urls)}")
    print(f"  Corpus size:         {len(corpus):,} bytes")
    print(f"  API endpoints:       {len(extracted['endpoints'])}")
    print(f"  Full URLs:           {len(extracted['full_urls'])}")
    print(f"  Internal/dev URLs:   {len(extracted['internal_urls'])}")
    print(f"  In-scope URLs:       {len(extracted['in_scope_urls'])}")
    print(f"  Secrets:             {len(extracted['secrets'])}")
    print(f"  IDOR patterns:       {len(extracted['idor_patterns'])}")
    print(f"  Role references:     {len(extracted['roles'])}")
    print(f"  Debug references:    {len(extracted['debug_refs'])}")
    print(f"  GraphQL references:  {len(extracted['graphql'])}")
    print(f"  WebSocket URLs:      {len(extracted['websockets'])}")
    print(f"  Output:              {out}")
    print("=" * 50)

    if extracted["secrets"]:
        print("")
        print("[!] SECRETS FOUND - review secrets.txt immediately!")

    if extracted["internal_urls"]:
        print("[!] Internal/dev URLs found - potential scope expansion")

    print("")

    return {
        "endpoints": extracted["endpoints"],
        "secrets": extracted["secrets"],
        "internal_urls": extracted["internal_urls"],
        "in_scope_urls": extracted["in_scope_urls"],
        "js_files": fetched_urls,
        "findings": findings,
    }
