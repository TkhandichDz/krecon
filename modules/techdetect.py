"""
krecon :: techdetect
كشف التقنيات المستخدمة على المواقع الحية وتشغيل فحوصات موجهة لكل تقنية
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path


# ── ثوابت المسارات والفحوصات ────────────────────────────────

# مسارات ووردبريس التي نبحث عنها في HTML الصفحة الرئيسية
_WP_SIGNATURES = ("/wp-content/", "/wp-includes/", "wp-json")

# نقاط نهاية ووردبريس للفحص الإضافي
_WP_PROBES = [
    ("/wp-json/wp/v2/users", "wp_user_enum"),
    ("/wp-json/wp/v2/pages?per_page=3", "wp_pages"),
    ("/wp-json/", "wp_namespace"),
]

# مسارات GraphQL المحتملة
_GQL_PATHS = ["/graphql", "/api/graphql", "/api/bff", "/query"]

# استعلام الاستبطان الكامل
_GQL_INTROSPECTION = json.dumps({
    "query": "{__schema{types{name kind}}}"
})

# استعلام بديل عند تعطيل الاستبطان
_GQL_FIELD_SUGGESTION = json.dumps({
    "query": '{__type(name:"Query"){name}}'
})

# مسارات وثائق الـ API
_API_DOC_PATHS = [
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/swagger-ui/",
    "/redoc",
]

# مسارات تسريب المعلومات الشائعة
_DISCLOSURE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/server-status",
    "/debug",
    "/actuator/health",
    "/info",
    "/.well-known/security.txt",
    "/robots.txt",
]


# ── مساعدات الطلبات ─────────────────────────────────────────

def _build_opener(config: dict) -> urllib.request.OpenerDirector:
    """إنشاء opener مع تجاهل أخطاء الشهادات للمواقع ذات الشهادات المنتهية"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handler = urllib.request.HTTPSHandler(context=ctx)
    return urllib.request.build_opener(handler)


def _fetch(
    url: str,
    config: dict,
    opener: urllib.request.OpenerDirector,
    *,
    method: str = "GET",
    data: bytes | None = None,
    content_type: str | None = None,
    timeout: int = 10,
) -> tuple[int, str]:
    """
    إرسال طلب HTTP وإرجاع كود الحالة والمحتوى
    يتعامل مع الأخطاء بشكل آمن ويعيد (0, "") عند الفشل
    """
    handle = config.get("handle", "krecon")
    headers = {
        "User-Agent": f"krecon/{handle}",
        "X-Bug-Bounty": handle,
    }
    if content_type:
        headers["Content-Type"] = content_type

    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    except urllib.error.HTTPError as exc:
        # بعض الردود مثل 403 تهمنا أيضا
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, body
    except (urllib.error.URLError, OSError, TimeoutError):
        # فشل الاتصال أو انتهاء المهلة — نتجاهل بهدوء
        return 0, ""
    except Exception:
        # أي خطأ غير متوقع
        return 0, ""


def _delay(config: dict) -> None:
    """تطبيق التأخير بين الطلبات حسب الإعدادات"""
    ms = config.get("delay_ms", 300)
    if ms > 0:
        time.sleep(ms / 1000)


def _origin(url: str) -> str:
    """استخراج الأصل (scheme + host) من الرابط"""
    # "https://example.com/path" -> "https://example.com"
    parts = url.split("://", 1)
    if len(parts) == 2:
        scheme, rest = parts
        host = rest.split("/", 1)[0]
        return f"{scheme}://{host}"
    return url.rstrip("/")


# ── كشف ووردبريس ─────────────────────────────────────────────

def _detect_wordpress(
    url: str,
    html: str,
    config: dict,
    opener: urllib.request.OpenerDirector,
    techs: list[dict],
    probes: list[dict],
) -> None:
    """فحص إذا كان الموقع يستخدم ووردبريس وتشغيل الفحوصات الموجهة"""
    # البحث عن بصمات ووردبريس في الصفحة الرئيسية
    found = any(sig in html for sig in _WP_SIGNATURES)
    if not found:
        return

    origin = _origin(url)
    techs.append({"url": url, "tech": "WordPress"})
    print(f"  \U0001f50d WordPress detected on {url}")

    # تشغيل الفحوصات الموجهة لووردبريس
    for path, probe_type in _WP_PROBES:
        _delay(config)
        probe_url = f"{origin}{path}"
        status, body = _fetch(probe_url, config, opener)

        if status == 200 and body.strip():
            probes.append({
                "url": probe_url,
                "type": probe_type,
                "result": body[:2000],  # تقليص الاستجابات الكبيرة
            })
            print(f"  ⚠️  {probe_type}: exposed ({probe_url})")
        else:
            print(f"  ✅ {probe_type}: protected (HTTP {status})")


# ── كشف GraphQL ──────────────────────────────────────────────

def _detect_graphql(
    url: str,
    config: dict,
    opener: urllib.request.OpenerDirector,
    techs: list[dict],
    probes: list[dict],
) -> None:
    """محاولة اكتشاف نقطة نهاية GraphQL واختبار الاستبطان"""
    origin = _origin(url)

    for path in _GQL_PATHS:
        _delay(config)
        gql_url = f"{origin}{path}"

        # محاولة إرسال استعلام الاستبطان
        status, body = _fetch(
            gql_url,
            config,
            opener,
            method="POST",
            data=_GQL_INTROSPECTION.encode(),
            content_type="application/json",
        )

        # التحقق من أن الرد يحتوي على بيانات GraphQL
        if status == 200 and ("__schema" in body or '"data"' in body):
            techs.append({"url": gql_url, "tech": "GraphQL"})
            probes.append({
                "url": gql_url,
                "type": "graphql_introspection",
                "result": body[:2000],
            })
            print(f"  \U0001f50d GraphQL detected on {gql_url}")
            print(f"  ⚠️  graphql_introspection: exposed")
            return

        # إذا رُفض الاستبطان لكن النقطة موجودة، نجرب الاستعلام البديل
        if status in (200, 400) and (
            "graphql" in body.lower()
            or '"errors"' in body
            or "introspection" in body.lower()
        ):
            techs.append({"url": gql_url, "tech": "GraphQL"})
            print(f"  \U0001f50d GraphQL detected on {gql_url} (introspection disabled)")

            # محاولة استعلام اقتراح الحقول
            _delay(config)
            status2, body2 = _fetch(
                gql_url,
                config,
                opener,
                method="POST",
                data=_GQL_FIELD_SUGGESTION.encode(),
                content_type="application/json",
            )
            result_text = body2[:2000] if status2 in (200, 400) else f"HTTP {status2}"
            probes.append({
                "url": gql_url,
                "type": "graphql_field_suggestion",
                "result": result_text,
            })
            if status2 == 200 and '"data"' in body2:
                print(f"  ⚠️  graphql_field_suggestion: responded")
            else:
                print(f"  ✅ graphql_field_suggestion: blocked")
            return


# ── كشف وثائق الـ API ────────────────────────────────────────

def _detect_api_docs(
    url: str,
    config: dict,
    opener: urllib.request.OpenerDirector,
    techs: list[dict],
    probes: list[dict],
) -> None:
    """البحث عن وثائق API مكشوفة (Swagger, OpenAPI, Redoc)"""
    origin = _origin(url)

    for path in _API_DOC_PATHS:
        _delay(config)
        doc_url = f"{origin}{path}"
        status, body = _fetch(doc_url, config, opener)

        if status == 200 and len(body.strip()) > 50:
            # ── كشف False Positive: صفحة HTML عاديّة ليست وثائق API
            body_lower = body.lower()
            is_html_page = body_lower.strip().startswith(("<!doctype", "<html"))
            # وثائق Swagger/OpenAPI الحقيقيّة = JSON أو YAML، لا HTML
            if is_html_page and path in ("/swagger.json", "/openapi.json"):
                continue
            # swagger-ui الحقيقي يحوي "swagger" في HTML
            if is_html_page and path == "/swagger-ui/" and "swagger" not in body_lower:
                continue
            # redoc الحقيقي يحوي "redoc" في HTML
            if is_html_page and path == "/redoc" and "redoc" not in body_lower:
                continue
            # api-docs الحقيقي = JSON عادةً
            if is_html_page and path == "/api-docs" and '"paths"' not in body and '"openapi"' not in body:
                continue

            techs.append({"url": doc_url, "tech": "API Documentation"})
            probes.append({
                "url": doc_url,
                "type": "api_docs",
                "result": body[:2000],
            })
            print(f"  ⚠️  API docs exposed: {doc_url}")


# ── كشف تسريب المعلومات ──────────────────────────────────────

def _detect_info_disclosure(
    url: str,
    config: dict,
    opener: urllib.request.OpenerDirector,
    probes: list[dict],
) -> None:
    """فحص مسارات تسريب المعلومات الشائعة"""
    origin = _origin(url)

    for path in _DISCLOSURE_PATHS:
        _delay(config)
        check_url = f"{origin}{path}"
        status, body = _fetch(check_url, config, opener)

        if status == 200 and len(body.strip()) > 0:
            # ── كشف False Positive: إذا كان الردّ صفحة HTML عاديّة (SPA/redirect catch-all)
            # فهو ليس تسريبًا حقيقيًّا. نتحقّق بعدّة طرق:
            body_lower = body.lower()
            is_html_page = body_lower.strip().startswith(("<!doctype", "<html"))
            # .git/HEAD الحقيقي يبدأ بـ "ref: refs/" ولا يحوي HTML
            if path == "/.git/HEAD" and (is_html_page or "ref: refs/" not in body):
                continue
            # .env الحقيقي يحوي KEY=VALUE ولا يحوي HTML tags
            if path == "/.env" and (is_html_page or "=" not in body[:500] or "<html" in body_lower):
                continue
            # swagger/openapi الحقيقي يبدأ بـ { (JSON) لا HTML
            if path in ("/swagger.json", "/openapi.json") and is_html_page:
                continue
            # /robots.txt الحقيقي لا يحوي HTML
            if path == "/robots.txt" and is_html_page:
                continue
            # /server-status الحقيقي يحوي "Apache Server Status" أو جداول
            if path == "/server-status" and is_html_page and "server status" not in body_lower:
                continue
            # catch-all عامّ: إذا كان HTML ويحوي <title> لا علاقة له بالمسار
            if is_html_page and path in ("/.env", "/.git/HEAD", "/debug", "/actuator/health", "/info"):
                continue

            # تصنيف حسب خطورة المسار
            if path in ("/.git/HEAD", "/.env"):
                label = "critical_disclosure"
                print(f"  ⚠️  CRITICAL: {path} exposed on {origin}")
            elif path in ("/server-status", "/debug", "/actuator/health"):
                label = "sensitive_disclosure"
                print(f"  ⚠️  Sensitive endpoint exposed: {check_url}")
            else:
                label = "info_disclosure"
                print(f"  \U0001f50d Info found: {check_url}")

            probes.append({
                "url": check_url,
                "type": label,
                "result": body[:2000],
            })
        else:
            # لا نطبع شيئا عن المسارات المحمية لتقليل الضجيج
            pass


# ── حفظ النتائج ──────────────────────────────────────────────

def _save_json(data: dict, path: Path) -> None:
    """حفظ النتائج بصيغة JSON"""
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _save_summary(data: dict, path: Path) -> None:
    """حفظ ملخص مقروء للنتائج"""
    lines: list[str] = []
    lines.append("=" * 60)
    lines.append("  TECHNOLOGY DETECTION SUMMARY")
    lines.append("=" * 60)
    lines.append("")

    # ملخص التقنيات المكتشفة
    techs = data.get("technologies", [])
    if techs:
        lines.append(f"Technologies detected: {len(techs)}")
        lines.append("-" * 40)
        for t in techs:
            lines.append(f"  [{t['tech']}] {t['url']}")
        lines.append("")
    else:
        lines.append("No technologies fingerprinted.")
        lines.append("")

    # ملخص الفحوصات
    probes_list = data.get("probes", [])
    if probes_list:
        lines.append(f"Probe results: {len(probes_list)}")
        lines.append("-" * 40)
        for p in probes_list:
            # عرض أول 120 حرف من النتيجة فقط
            snippet = p["result"][:120].replace("\n", " ")
            lines.append(f"  [{p['type']}] {p['url']}")
            lines.append(f"    -> {snippet}...")
            lines.append("")
    else:
        lines.append("No exposed endpoints found.")

    lines.append("=" * 60)
    path.write_text("\n".join(lines) + "\n")


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(live_urls: list[str], output_dir: str, config: dict) -> dict:
    """
    تشغيل كشف التقنيات والفحوصات الموجهة على قائمة المواقع الحية
    يعيد قاموسا يحتوي على:
      technologies — قائمة بالتقنيات المكتشفة (url + tech)
      probes — قائمة بنتائج الفحوصات (url + type + result)
    """
    print("[*] Starting technology detection and targeted probes")

    if not live_urls:
        print("[!] No live URLs provided, skipping tech detection")
        return {"technologies": [], "probes": []}

    # إنشاء opener واحد لإعادة الاستخدام
    opener = _build_opener(config)

    techs: list[dict] = []
    probes: list[dict] = []

    for url in live_urls:
        print(f"\n[*] Probing {url}")

        # ── جلب الصفحة الرئيسية للتحليل ──
        _delay(config)
        status, html = _fetch(url, config, opener)
        if status == 0:
            print(f"  [!] Could not reach {url}, skipping")
            continue

        # ── كشف ووردبريس ──
        _detect_wordpress(url, html, config, opener, techs, probes)

        # ── كشف GraphQL ──
        _detect_graphql(url, config, opener, techs, probes)

        # ── كشف وثائق API ──
        _detect_api_docs(url, config, opener, techs, probes)

        # ── كشف تسريب المعلومات ──
        _detect_info_disclosure(url, config, opener, probes)

    # ── تجميع النتائج ──
    result = {
        "technologies": techs,
        "probes": probes,
    }

    # ── حفظ الملفات ──
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    json_path = out / "tech_probes.json"
    _save_json(result, json_path)

    summary_path = out / "tech_summary.txt"
    _save_summary(result, summary_path)

    # ── طباعة الملخص النهائي ──
    print(f"\n[+] {len(techs)} technologies detected, {len(probes)} probe hits")
    print(f"[+] Results saved to {json_path}")
    print(f"[+] Summary saved to {summary_path}")

    return result
