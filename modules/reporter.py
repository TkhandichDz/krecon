"""
krecon :: reporter
توليد تقرير HTML شامل وجميل من نتائج الاستطلاع
"""

from __future__ import annotations

import html
import os
from datetime import datetime, timezone
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────


def _esc(text: str) -> str:
    """تهريب النص لمنع حقن HTML"""
    return html.escape(str(text), quote=True)


def _count_or_zero(data, key: str | None = None) -> int:
    """حساب عدد العناصر بأمان حتى لو كانت البيانات ناقصة"""
    if data is None:
        return 0
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict) and key:
        val = data.get(key)
        if isinstance(val, list):
            return len(val)
        if isinstance(val, (int, float)):
            return int(val)
    if isinstance(data, (int, float)):
        return int(data)
    return 0


def _severity_color(count: int, thresholds: tuple[int, int] = (0, 1)) -> str:
    """اختيار اللون حسب شدة العدد: أخضر / أصفر / أحمر"""
    if count <= thresholds[0]:
        return "#00e676"  # أخضر
    if count <= thresholds[1]:
        return "#ffab00"  # أصفر
    return "#ff1744"      # أحمر


# ── بناء أقسام التقرير ────────────────────────────────────────


def _build_css() -> str:
    """إنشاء أنماط CSS الداخلية للتقرير"""
    return """
    <style>
        /* ── إعادة التهيئة والأساسيات ── */
        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            background: #1a1a2e;
            color: #e0e0e0;
            font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
            line-height: 1.6;
            padding: 0 16px;
        }

        /* ── الحاوية الرئيسية ── */
        .container {
            max-width: 1100px;
            margin: 0 auto;
            padding-block: 32px;
        }

        /* ── الرأس ── */
        .header {
            text-align: center;
            padding: 40px 20px 30px;
            border-bottom: 2px solid #00d4ff33;
            margin-bottom: 32px;
        }

        .logo {
            font-size: 2.8rem;
            font-weight: 800;
            letter-spacing: 3px;
            color: #00d4ff;
            text-transform: uppercase;
            margin-bottom: 8px;
        }

        .logo span {
            color: #ff1744;
        }

        .meta {
            color: #9e9e9e;
            font-size: 0.9rem;
            margin-top: 8px;
        }

        .meta strong {
            color: #e0e0e0;
        }

        .target-domain {
            font-size: 1.4rem;
            color: #e0e0e0;
            margin-top: 4px;
            font-weight: 600;
        }

        /* ── بطاقات الملخص ── */
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 16px;
            margin-bottom: 32px;
        }

        .card {
            background: #16213e;
            border-radius: 12px;
            padding: 20px 16px;
            text-align: center;
            border: 1px solid #0f3460;
            transition: transform 0.15s;
        }

        .card:hover {
            transform: translateY(-3px);
        }

        .card-value {
            font-size: 2rem;
            font-weight: 700;
            display: block;
        }

        .card-label {
            font-size: 0.85rem;
            color: #9e9e9e;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-top: 4px;
        }

        /* ── الأقسام ── */
        .section {
            background: #16213e;
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
            border: 1px solid #0f3460;
        }

        .section-title {
            font-size: 1.3rem;
            color: #00d4ff;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 1px solid #0f346066;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .section-title .icon {
            font-size: 1.1rem;
        }

        /* ── صندوق النتائج العالية الخطورة ── */
        .alert-box {
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 12px;
            border-left: 4px solid;
        }

        .alert-critical {
            background: #ff174415;
            border-color: #ff1744;
        }

        .alert-warning {
            background: #ffab0015;
            border-color: #ffab00;
        }

        .alert-info {
            background: #00d4ff10;
            border-color: #00d4ff;
        }

        .alert-title {
            font-weight: 700;
            margin-bottom: 6px;
        }

        .alert-critical .alert-title { color: #ff1744; }
        .alert-warning .alert-title { color: #ffab00; }
        .alert-info .alert-title { color: #00d4ff; }

        /* ── الجداول ── */
        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
        }

        th {
            background: #0f3460;
            color: #00d4ff;
            padding: 10px 14px;
            text-align: left;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.8rem;
            letter-spacing: 0.5px;
        }

        td {
            padding: 8px 14px;
            border-bottom: 1px solid #0f346044;
            word-break: break-all;
        }

        tr:nth-child(even) td {
            background: #1a1a2e55;
        }

        tr:hover td {
            background: #00d4ff0a;
        }

        /* ── الشارات ── */
        .badge {
            display: inline-block;
            padding: 2px 10px;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .badge-live {
            background: #00e67622;
            color: #00e676;
            border: 1px solid #00e67644;
        }

        .badge-dead {
            background: #ff174422;
            color: #ff1744;
            border: 1px solid #ff174444;
        }

        .badge-redirect {
            background: #ffab0022;
            color: #ffab00;
            border: 1px solid #ffab0044;
        }

        .badge-tech {
            background: #7c4dff22;
            color: #b388ff;
            border: 1px solid #7c4dff44;
            margin: 2px;
        }

        .badge-vuln {
            background: #ff174422;
            color: #ff1744;
            border: 1px solid #ff174444;
            margin: 2px;
        }

        /* ── العناصر القابلة للطي ── */
        details {
            margin-bottom: 8px;
        }

        summary {
            cursor: pointer;
            padding: 10px 14px;
            background: #0f346033;
            border-radius: 6px;
            font-weight: 600;
            color: #e0e0e0;
            list-style: none;
            display: flex;
            align-items: center;
            justify-content: space-between;
            transition: background 0.15s;
        }

        summary:hover {
            background: #0f346066;
        }

        summary::after {
            content: "\\25B6";
            font-size: 0.7rem;
            color: #00d4ff;
            transition: transform 0.2s;
        }

        details[open] > summary::after {
            transform: rotate(90deg);
        }

        details[open] > summary {
            border-radius: 6px 6px 0 0;
            margin-bottom: 0;
        }

        .detail-content {
            background: #1a1a2eaa;
            border: 1px solid #0f346033;
            border-top: none;
            border-radius: 0 0 6px 6px;
            padding: 12px 14px;
        }

        /* ── كتل الكود ── */
        code, .code-block {
            font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
            font-size: 0.85rem;
        }

        .code-block {
            background: #0d1117;
            border: 1px solid #0f346044;
            border-radius: 6px;
            padding: 12px 16px;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
            line-height: 1.5;
            color: #c9d1d9;
            max-height: 300px;
            overflow-y: auto;
        }

        .code-block a {
            color: #00d4ff;
            text-decoration: none;
        }

        .code-block a:hover {
            text-decoration: underline;
        }

        /* ── العداد بجانب العنوان ── */
        .count-badge {
            background: #00d4ff22;
            color: #00d4ff;
            padding: 2px 10px;
            border-radius: 12px;
            font-size: 0.8rem;
            font-weight: 700;
            margin-left: auto;
        }

        /* ── التذييل ── */
        .footer {
            text-align: center;
            padding: 24px 16px;
            color: #9e9e9e;
            font-size: 0.85rem;
            border-top: 1px solid #0f346033;
            margin-top: 16px;
        }

        .footer strong {
            color: #00d4ff;
        }

        /* ── قائمة بدون نقاط ── */
        .clean-list {
            list-style: none;
            padding: 0;
        }

        .clean-list li {
            padding: 4px 0;
            border-bottom: 1px solid #0f346022;
        }

        .clean-list li:last-child {
            border-bottom: none;
        }

        /* ── لا توجد بيانات ── */
        .empty-note {
            color: #9e9e9e;
            font-style: italic;
            padding: 16px;
            text-align: center;
        }
    </style>
    """


def _build_header(domain: str, config: dict) -> str:
    """بناء قسم الرأس مع الشعار ومعلومات الفحص"""
    handle = _esc(config.get("handle", "kadi"))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"""
    <div class="header">
        <div class="logo">k<span>recon</span></div>
        <div class="target-domain">{_esc(domain)}</div>
        <div class="meta">
            Scan date: <strong>{now}</strong>
            &nbsp;&bull;&nbsp;
            Researcher: <strong>@{handle}</strong>
        </div>
    </div>
    """


def _build_summary_cards(results: dict) -> str:
    """بناء بطاقات الملخص بالأرقام الرئيسية مع ألوان حسب الشدة"""
    # حساب الإحصائيات الرئيسية
    sub_count = _count_or_zero(results.get("subdomains"))
    live_count = _count_or_zero(results.get("live_hosts"))
    url_count = _count_or_zero(results.get("urls"))
    param_count = _count_or_zero(results.get("params"))

    # عدد ملفات JS من تحليل JS
    js_data = results.get("js_analysis") or {}
    js_count = _count_or_zero(js_data.get("files") if isinstance(js_data, dict) else None)

    # عدد الأسرار المكتشفة
    secrets_list = js_data.get("secrets", []) if isinstance(js_data, dict) else []
    secrets_count = len(secrets_list) if isinstance(secrets_list, list) else 0

    cards = [
        ("Subdomains",  sub_count,     _severity_color(0)),
        ("Live Hosts",  live_count,    _severity_color(0)),
        ("URLs",        url_count,     _severity_color(0)),
        ("Parameters",  param_count,   "#00d4ff"),
        ("JS Files",    js_count,      "#b388ff"),
        ("Secrets",     secrets_count, _severity_color(secrets_count, (0, 0))),
    ]

    rows = []
    for label, value, color in cards:
        rows.append(
            f'<div class="card">'
            f'<span class="card-value" style="color:{color}">{value}</span>'
            f'<span class="card-label">{_esc(label)}</span>'
            f'</div>'
        )

    return f'<div class="summary-grid">{"".join(rows)}</div>'


def _build_high_priority(results: dict) -> str:
    """بناء قسم النتائج ذات الأولوية العالية: الأسرار والروابط الداخلية والتقنيات المكشوفة"""
    js_data = results.get("js_analysis") or {}
    if not isinstance(js_data, dict):
        return ""

    secrets = js_data.get("secrets", [])
    internal = js_data.get("internal_urls", [])

    # جمع التقنيات الحساسة من tech_probes
    tech_probes = results.get("tech_probes") or {}
    exposed_items: list[str] = []
    if isinstance(tech_probes, dict):
        for probe_name, probe_data in tech_probes.items():
            if isinstance(probe_data, dict):
                findings = probe_data.get("findings", [])
                if findings:
                    exposed_items.extend(
                        f"{_esc(probe_name)}: {_esc(str(f))}"
                        for f in (findings if isinstance(findings, list) else [findings])
                    )
            elif isinstance(probe_data, list) and probe_data:
                exposed_items.extend(
                    f"{_esc(probe_name)}: {_esc(str(f))}"
                    for f in probe_data
                )

    # إذا لا توجد نتائج عالية الأولوية، نتخطى القسم
    if not secrets and not internal and not exposed_items:
        return ""

    blocks = []

    # الأسرار المكتشفة — خطورة عالية
    if isinstance(secrets, list) and secrets:
        items_html = "\n".join(
            f"<li><code>{_esc(str(s))}</code></li>"
            for s in secrets[:50]  # تحديد أقصى 50 عنصر
        )
        extra = f" <em>(showing 50 of {len(secrets)})</em>" if len(secrets) > 50 else ""
        blocks.append(
            f'<div class="alert-box alert-critical">'
            f'<div class="alert-title">Secrets / API Keys Found ({len(secrets)}){extra}</div>'
            f'<ul class="clean-list">{items_html}</ul>'
            f'</div>'
        )

    # الروابط الداخلية المكتشفة — تحذير
    if isinstance(internal, list) and internal:
        items_html = "\n".join(
            f"<li><code>{_esc(str(u))}</code></li>"
            for u in internal[:30]
        )
        extra = f" <em>(showing 30 of {len(internal)})</em>" if len(internal) > 30 else ""
        blocks.append(
            f'<div class="alert-box alert-warning">'
            f'<div class="alert-title">Internal / Private URLs ({len(internal)}){extra}</div>'
            f'<ul class="clean-list">{items_html}</ul>'
            f'</div>'
        )

    # التقنيات المكشوفة — معلومات
    if exposed_items:
        items_html = "\n".join(
            f"<li>{item}</li>"
            for item in exposed_items[:30]
        )
        blocks.append(
            f'<div class="alert-box alert-info">'
            f'<div class="alert-title">Exposed Technology / Endpoints ({len(exposed_items)})</div>'
            f'<ul class="clean-list">{items_html}</ul>'
            f'</div>'
        )

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">!!</span> High-Priority Findings</div>'
        f'{"".join(blocks)}'
        f'</div>'
    )


def _status_badge(code: int) -> str:
    """إنشاء شارة حالة HTTP ملونة"""
    if 200 <= code < 300:
        cls = "badge-live"
        label = "LIVE"
    elif 300 <= code < 400:
        cls = "badge-redirect"
        label = f"{code}"
    elif code == 0:
        cls = "badge-dead"
        label = "DEAD"
    else:
        cls = "badge-dead"
        label = f"{code}"
    return f'<span class="badge {cls}">{label}</span>'


def _build_subdomains_table(results: dict) -> str:
    """بناء جدول النطاقات الفرعية مع حالة كل منها"""
    subdomains = results.get("subdomains")
    if not subdomains:
        return ""

    # بناء فهرس سريع للمضيفين الأحياء حسب اسم النطاق
    live_hosts = results.get("live_hosts") or []
    live_index: dict[str, dict] = {}
    for host in live_hosts:
        if not isinstance(host, dict):
            continue
        url = host.get("url", "")
        # استخراج اسم النطاق من الرابط
        hostname = url.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
        if hostname:
            live_index[hostname] = host

    rows = []
    for sub in subdomains if isinstance(subdomains, list) else []:
        sub_lower = str(sub).lower()
        info = live_index.get(sub_lower, {})
        status = info.get("status_code", 0)
        title = info.get("title", "")
        techs = info.get("tech", [])
        url = info.get("url", "")

        badge = _status_badge(status)
        tech_html = " ".join(
            f'<span class="badge badge-tech">{_esc(t)}</span>'
            for t in (techs if isinstance(techs, list) else [])
        ) or '<span style="color:#9e9e9e">--</span>'

        display_sub = f'<a href="{_esc(url)}" style="color:#e0e0e0;text-decoration:none">{_esc(sub_lower)}</a>' if url else _esc(sub_lower)

        rows.append(
            f"<tr>"
            f"<td>{display_sub}</td>"
            f"<td>{badge}</td>"
            f"<td>{_esc(title)}</td>"
            f"<td>{tech_html}</td>"
            f"</tr>"
        )

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">@</span> Subdomains'
        f'<span class="count-badge">{len(subdomains)}</span>'
        f'</div>'
        f'<div class="table-wrap"><table>'
        f"<thead><tr>"
        f"<th>Subdomain</th><th>Status</th><th>Title</th><th>Technologies</th>"
        f"</tr></thead>"
        f'<tbody>{"".join(rows)}</tbody>'
        f"</table></div></div>"
    )


def _build_tech_section(results: dict) -> str:
    """بناء قسم كشف التقنيات مع تفاصيل كل تقنية"""
    live_hosts = results.get("live_hosts") or []
    tech_probes = results.get("tech_probes") or {}

    # جمع كل التقنيات المكتشفة من المضيفين الأحياء
    tech_map: dict[str, list[str]] = {}
    for host in live_hosts:
        if not isinstance(host, dict):
            continue
        url = host.get("url", "")
        for tech in (host.get("tech") or []):
            tech_name = str(tech).strip()
            if tech_name:
                tech_map.setdefault(tech_name, []).append(url)

    # إذا لا توجد تقنيات ولا فحوصات، نتخطى
    if not tech_map and not tech_probes:
        return ""

    blocks = []

    # عرض التقنيات المكتشفة من البصمات
    if tech_map:
        items = []
        for tech_name in sorted(tech_map.keys()):
            hosts_using = tech_map[tech_name]
            count = len(hosts_using)
            # عرض أول 5 مضيفين فقط
            preview = ", ".join(_esc(h) for h in hosts_using[:5])
            extra = f" +{count - 5} more" if count > 5 else ""
            items.append(
                f"<tr>"
                f'<td><span class="badge badge-tech">{_esc(tech_name)}</span></td>'
                f"<td>{count}</td>"
                f"<td><code>{preview}{extra}</code></td>"
                f"</tr>"
            )
        blocks.append(
            f'<div class="table-wrap"><table>'
            f"<thead><tr><th>Technology</th><th>Hosts</th><th>Found On</th></tr></thead>"
            f'<tbody>{"".join(items)}</tbody>'
            f"</table></div>"
        )

    # عرض نتائج الفحوصات التقنية المتخصصة
    if isinstance(tech_probes, dict) and tech_probes:
        for probe_name, probe_data in tech_probes.items():
            if probe_data is None:
                continue

            content_lines: list[str] = []

            if isinstance(probe_data, dict):
                for key, val in probe_data.items():
                    if isinstance(val, list):
                        for item in val:
                            content_lines.append(_esc(str(item)))
                    elif val:
                        content_lines.append(f"{_esc(key)}: {_esc(str(val))}")
            elif isinstance(probe_data, list):
                for item in probe_data:
                    content_lines.append(_esc(str(item)))
            elif probe_data:
                content_lines.append(_esc(str(probe_data)))

            if not content_lines:
                continue

            blocks.append(
                f"<details>"
                f'<summary>{_esc(probe_name).upper()} Probe '
                f'<span class="count-badge">{len(content_lines)}</span></summary>'
                f'<div class="detail-content">'
                f'<div class="code-block">{chr(10).join(content_lines)}</div>'
                f"</div></details>"
            )

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">#</span> Technology Detection</div>'
        f'{"".join(blocks)}'
        f'</div>'
    )


def _build_classifications(results: dict) -> str:
    """بناء قسم تصنيف الروابط حسب نوع الثغرة مع قوائم قابلة للطي"""
    classifications = results.get("classifications")
    if not classifications or not isinstance(classifications, dict):
        return ""

    # ألوان حسب فئة الثغرة
    vuln_colors: dict[str, str] = {
        "idor":     "#ff1744",
        "ssrf":     "#ff9100",
        "xss":      "#ffea00",
        "sqli":     "#ff1744",
        "lfi":      "#ff1744",
        "rce":      "#ff1744",
        "redirect": "#ffab00",
        "upload":   "#ffab00",
        "api":      "#00d4ff",
        "admin":    "#ff1744",
        "debug":    "#ffab00",
        "auth":     "#ff9100",
        "graphql":  "#b388ff",
    }

    blocks = []
    # ترتيب التصنيفات حسب عدد الروابط (الأكثر أولا)
    sorted_cats = sorted(
        classifications.items(),
        key=lambda kv: len(kv[1]) if isinstance(kv[1], list) else 0,
        reverse=True,
    )

    for cat_name, cat_urls in sorted_cats:
        if not isinstance(cat_urls, list) or not cat_urls:
            continue

        count = len(cat_urls)
        color = vuln_colors.get(cat_name.lower(), "#00d4ff")

        # بناء قائمة الروابط
        url_lines = "\n".join(
            _esc(str(u)) for u in cat_urls[:100]
        )
        extra = f"\n... and {count - 100} more" if count > 100 else ""

        blocks.append(
            f"<details>"
            f"<summary>"
            f'<span><span class="badge badge-vuln" style="background:{color}22;color:{color};border-color:{color}44">'
            f"{_esc(cat_name.upper())}</span>"
            f" &mdash; {count} URL{'s' if count != 1 else ''}</span>"
            f'<span class="count-badge">{count}</span>'
            f"</summary>"
            f'<div class="detail-content">'
            f'<div class="code-block">{url_lines}{extra}</div>'
            f"</div></details>"
        )

    if not blocks:
        return ""

    total = sum(
        len(v) for v in classifications.values()
        if isinstance(v, list)
    )

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">~</span> URL Classifications'
        f'<span class="count-badge">{total} total</span>'
        f'</div>'
        f'{"".join(blocks)}'
        f'</div>'
    )


def _build_js_analysis(results: dict) -> str:
    """بناء قسم تحليل ملفات JavaScript: النقاط النهائية والأسرار والروابط الداخلية"""
    js_data = results.get("js_analysis")
    if not js_data or not isinstance(js_data, dict):
        return ""

    endpoints = js_data.get("endpoints", [])
    secrets = js_data.get("secrets", [])
    internal = js_data.get("internal_urls", [])
    files = js_data.get("files", [])

    # إذا لا توجد نتائج على الإطلاق، نتخطى
    if not endpoints and not secrets and not internal and not files:
        return ""

    blocks = []

    # ملفات JS المحللة
    if isinstance(files, list) and files:
        file_lines = "\n".join(_esc(str(f)) for f in files[:50])
        extra = f"\n... and {len(files) - 50} more" if len(files) > 50 else ""
        blocks.append(
            f"<details>"
            f'<summary>Analyzed JS Files <span class="count-badge">{len(files)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{file_lines}{extra}</div>'
            f"</div></details>"
        )

    # النقاط النهائية المستخرجة
    if isinstance(endpoints, list) and endpoints:
        ep_lines = "\n".join(_esc(str(e)) for e in endpoints[:200])
        extra = f"\n... and {len(endpoints) - 200} more" if len(endpoints) > 200 else ""
        blocks.append(
            f"<details>"
            f'<summary>Extracted Endpoints <span class="count-badge">{len(endpoints)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{ep_lines}{extra}</div>'
            f"</div></details>"
        )

    # الأسرار (ملخص إضافي هنا بجانب القسم العلوي)
    if isinstance(secrets, list) and secrets:
        s_lines = "\n".join(_esc(str(s)) for s in secrets[:50])
        extra = f"\n... and {len(secrets) - 50} more" if len(secrets) > 50 else ""
        blocks.append(
            f"<details open>"
            f'<summary>Secrets / Sensitive Strings <span class="count-badge" '
            f'style="background:#ff174422;color:#ff1744">{len(secrets)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{s_lines}{extra}</div>'
            f"</div></details>"
        )

    # الروابط الداخلية
    if isinstance(internal, list) and internal:
        int_lines = "\n".join(_esc(str(u)) for u in internal[:100])
        extra = f"\n... and {len(internal) - 100} more" if len(internal) > 100 else ""
        blocks.append(
            f"<details>"
            f'<summary>Internal / Private URLs <span class="count-badge" '
            f'style="background:#ffab0022;color:#ffab00">{len(internal)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{int_lines}{extra}</div>'
            f"</div></details>"
        )

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">&lt;/&gt;</span> JS Analysis</div>'
        f'{"".join(blocks)}'
        f'</div>'
    )


def _build_urls_section(results: dict) -> str:
    """بناء ملخص الروابط والمعاملات المكتشفة"""
    urls = results.get("urls")
    params = results.get("params")

    if not urls and not params:
        return ""

    blocks = []

    # عرض الروابط ذات المعاملات أولا (الأهم للاختبار)
    if isinstance(params, list) and params:
        param_lines = "\n".join(_esc(str(u)) for u in params[:200])
        extra = f"\n... and {len(params) - 200} more" if len(params) > 200 else ""
        blocks.append(
            f"<details>"
            f'<summary>Parameterized URLs (high value) '
            f'<span class="count-badge">{len(params)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{param_lines}{extra}</div>'
            f"</div></details>"
        )

    # جميع الروابط
    if isinstance(urls, list) and urls:
        url_lines = "\n".join(_esc(str(u)) for u in urls[:300])
        extra = f"\n... and {len(urls) - 300} more" if len(urls) > 300 else ""
        blocks.append(
            f"<details>"
            f'<summary>All Discovered URLs '
            f'<span class="count-badge">{len(urls)}</span></summary>'
            f'<div class="detail-content">'
            f'<div class="code-block">{url_lines}{extra}</div>'
            f"</div></details>"
        )

    url_count = len(urls) if isinstance(urls, list) else 0
    param_count = len(params) if isinstance(params, list) else 0

    return (
        f'<div class="section">'
        f'<div class="section-title">'
        f'<span class="icon">&gt;</span> URLs &amp; Parameters'
        f'<span class="count-badge">{url_count} URLs / {param_count} params</span>'
        f'</div>'
        f'{"".join(blocks)}'
        f'</div>'
    )


def _build_footer(config: dict) -> str:
    """بناء التذييل مع اسم الباحث والوقت"""
    handle = _esc(config.get("handle", "kadi"))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return (
        f'<div class="footer">'
        f'Generated by <strong>krecon</strong> &mdash; '
        f'@{handle} &bull; {now}'
        f'</div>'
    )


# ── النقطة الرئيسية ─────────────────────────────────────────


def run(domain: str, output_dir: str, results: dict, config: dict) -> str:
    """
    توليد تقرير HTML شامل من جميع نتائج الاستطلاع
    يحفظ التقرير في output_dir/report.html ويعيد مسار الملف

    المعاملات:
        domain    — النطاق المستهدف
        output_dir — مسار مجلد الإخراج
        results   — قاموس النتائج من جميع الوحدات:
                     subdomains, live_hosts, urls, params,
                     js_analysis, classifications, tech_probes
        config    — إعدادات krecon (من config.yaml)
    """
    print(f"[*] Generating HTML report for {domain}")

    # التأكد من وجود مجلد الإخراج
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # إذا لم يتم تمرير results، نعمل بقاموس فارغ
    if results is None:
        results = {}

    # ── تجميع أجزاء الصفحة ──
    parts: list[str] = []

    # الأنماط
    parts.append(_build_css())

    # بداية الحاوية
    parts.append('<div class="container">')

    # الرأس
    parts.append(_build_header(domain, config))

    # بطاقات الملخص
    parts.append(_build_summary_cards(results))

    # النتائج ذات الأولوية العالية (تظهر فقط إذا وُجدت)
    high_priority = _build_high_priority(results)
    if high_priority:
        parts.append(high_priority)

    # جدول النطاقات الفرعية
    subs_section = _build_subdomains_table(results)
    if subs_section:
        parts.append(subs_section)

    # كشف التقنيات
    tech_section = _build_tech_section(results)
    if tech_section:
        parts.append(tech_section)

    # تصنيف الروابط
    class_section = _build_classifications(results)
    if class_section:
        parts.append(class_section)

    # تحليل JS
    js_section = _build_js_analysis(results)
    if js_section:
        parts.append(js_section)

    # الروابط والمعاملات
    urls_section = _build_urls_section(results)
    if urls_section:
        parts.append(urls_section)

    # التذييل
    parts.append(_build_footer(config))

    # نهاية الحاوية
    parts.append("</div>")

    # ── تجميع HTML الكامل ──
    page = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="UTF-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        f"  <title>krecon :: {_esc(domain)}</title>\n"
        "</head>\n"
        "<body>\n"
        f"{''.join(parts)}\n"
        "</body>\n"
        "</html>"
    )

    # ── حفظ الملف ──
    report_path = out / "report.html"
    report_path.write_text(page, encoding="utf-8")

    print(f"[+] Report saved to {report_path}")
    print(f"[+] Open in browser: file://{report_path.resolve()}")

    return str(report_path)
