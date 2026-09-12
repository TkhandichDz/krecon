"""
krecon :: screenshot
التقاط صور للمواقع الحية وتوليد معرض HTML تفاعلي
"""

from __future__ import annotations

import html
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


# ── الحد الأقصى لعدد لقطات الشاشة ─────────────────────────────
_MAX_SCREENSHOTS = 50


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


def _esc(text: str) -> str:
    """تهريب النص لمنع حقن HTML"""
    return html.escape(str(text), quote=True)


def _status_color(code: int) -> str:
    """إرجاع لون CSS حسب كود حالة HTTP"""
    if code == 200:
        return "#00e676"
    if 300 <= code < 400:
        return "#448aff"
    if code == 403:
        return "#ff9100"
    if code >= 500:
        return "#ff1744"
    # أي كود آخر — رمادي
    return "#9e9e9e"


def _status_category(code: int) -> str:
    """تصنيف كود الحالة إلى فئة للفلترة"""
    if code == 200:
        return "200"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    return "other"


# ── التقاط عبر gowitness ────────────────────────────────────────

def _run_gowitness(urls_file: str, shots_dir: str) -> bool:
    """
    تشغيل gowitness لالتقاط الصور من ملف الروابط
    يعيد True إذا نجح، False إذا فشل
    """
    cmd = [
        "gowitness", "scan", "file",
        "-f", urls_file,
        "--screenshot-path", shots_dir,
    ]

    print(f"[*] Running gowitness on {urls_file} ...")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,  # خمس دقائق كحد أقصى
        )
        if proc.returncode == 0:
            # التحقق من أنه أنشأ ملفات فعلا
            shots = list(Path(shots_dir).glob("*.png"))
            if shots:
                print(f"[+] gowitness captured {len(shots)} screenshots")
                return True
            print("[!] gowitness finished but produced no screenshots")
            return False
        print(f"[!] gowitness exited with code {proc.returncode}")
        if proc.stderr.strip():
            print(f"[!] stderr: {proc.stderr.strip()[:200]}")
        return False
    except subprocess.TimeoutExpired:
        print("[!] gowitness timed out after 5 minutes")
        return False
    except Exception as exc:
        print(f"[!] gowitness error: {exc}")
        return False


# ── التقاط عبر cutycapt ────────────────────────────────────────

def _run_cutycapt(urls: list[str], shots_dir: str) -> bool:
    """
    التقاط الصور باستخدام cutycapt — واحدة تلو الأخرى
    يعيد True إذا التقط صورة واحدة على الأقل
    """
    captured = 0
    total = len(urls)

    print(f"[*] Running cutycapt on {total} URLs ...")

    for idx, url in enumerate(urls, 1):
        # تسمية الملف بناء على اسم المضيف
        safe_name = (
            url.replace("https://", "")
            .replace("http://", "")
            .replace("/", "_")
            .replace(":", "_")
            [:80]
        )
        out_path = os.path.join(shots_dir, f"{safe_name}.png")

        cmd = [
            "cutycapt",
            f"--url={url}",
            f"--out={out_path}",
            "--min-width=1280",
            "--delay=2000",
            "--insecure",
        ]

        try:
            subprocess.run(
                cmd,
                capture_output=True,
                timeout=30,  # 30 ثانية لكل لقطة
            )
            if os.path.isfile(out_path) and os.path.getsize(out_path) > 0:
                captured += 1
        except (subprocess.TimeoutExpired, Exception):
            pass

        if idx % 10 == 0 or idx == total:
            print(f"[*] Progress: {idx}/{total} ({captured} captured)")

    if captured > 0:
        print(f"[+] cutycapt captured {captured} screenshots")
        return True

    print("[!] cutycapt produced no screenshots")
    return False


# ── ربط الصور بالروابط ──────────────────────────────────────────

def _map_screenshots(shots_dir: str, urls: list[str]) -> dict[str, str]:
    """
    ربط كل رابط بصورته — البحث عن ملفات PNG التي تطابق اسم المضيف
    يعيد قاموسا: {url: مسار_الصورة_النسبي}
    """
    mapping: dict[str, str] = {}
    shot_files = {f.stem.lower(): f.name for f in Path(shots_dir).glob("*.png")}

    if not shot_files:
        return mapping

    for url in urls:
        # بناء اسم ملف مشابه لما تنتجه الأدوات
        hostname = (
            url.replace("https://", "")
            .replace("http://", "")
            .replace("/", "_")
            .replace(":", "_")
            [:80]
        )

        # محاولة المطابقة المباشرة
        key = hostname.lower()
        if key in shot_files:
            mapping[url] = shot_files[key]
            continue

        # محاولة المطابقة الجزئية عبر اسم المضيف فقط
        host_only = url.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
        for stem, fname in shot_files.items():
            if host_only in stem:
                mapping[url] = fname
                break

    return mapping


# ── تحليل بيانات httpx ─────────────────────────────────────────

def _load_httpx_data(output_dir: str) -> dict[str, dict]:
    """
    تحميل بيانات httpx من live.txt إذا وجدت (JSON-per-line)
    يعيد قاموسا: {url: {title, status_code, tech}}
    """
    data: dict[str, dict] = {}
    live_path = Path(output_dir).parent / "live.txt"

    if not live_path.is_file():
        return data

    for line in live_path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            url = obj.get("url", "")
            if url:
                tech = obj.get("tech", obj.get("technologies", []))
                if isinstance(tech, str):
                    tech = [t.strip() for t in tech.split(",") if t.strip()]
                data[url] = {
                    "title": obj.get("title", ""),
                    "status_code": int(obj.get("status_code", obj.get("status-code", 0))),
                    "tech": tech if isinstance(tech, list) else [],
                }
        except (json.JSONDecodeError, ValueError):
            continue

    return data


# ── توليد معرض HTML ─────────────────────────────────────────────

def _build_gallery(
    urls: list[str],
    shots_dir: str,
    screenshot_map: dict[str, str],
    httpx_data: dict[str, dict],
    config: dict,
) -> str:
    """
    بناء صفحة HTML للمعرض — ذاتية الاحتواء مع CSS و JS مضمنين
    """
    handle = _esc(config.get("handle", "kadi"))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total = len(urls)
    captured = len(screenshot_map)

    # ── بناء بطاقات ──
    cards_html: list[str] = []

    for url in urls:
        info = httpx_data.get(url, {})
        title = info.get("title", "")
        status = info.get("status_code", 0)
        tech_list = info.get("tech", [])
        color = _status_color(status)
        category = _status_category(status)

        # الصورة أو العنصر البديل
        img_file = screenshot_map.get(url)
        if img_file:
            img_html = (
                f'<img src="{_esc(img_file)}" alt="Screenshot of {_esc(url)}" '
                f'loading="lazy" class="card-img">'
            )
        else:
            img_html = (
                '<div class="card-placeholder">'
                '<span class="placeholder-icon">?</span>'
                '<span class="placeholder-text">No screenshot</span>'
                '</div>'
            )

        # شارات التقنيات
        tech_badges = ""
        if tech_list:
            badges = " ".join(
                f'<span class="tech-badge">{_esc(t)}</span>'
                for t in tech_list[:6]
            )
            extra = f' <span class="tech-badge">+{len(tech_list) - 6}</span>' if len(tech_list) > 6 else ""
            tech_badges = f'<div class="card-tech">{badges}{extra}</div>'

        # كود الحالة
        status_str = str(status) if status else "N/A"

        cards_html.append(
            f'<div class="card" data-status="{category}">'
            f'{img_html}'
            f'<div class="card-body">'
            f'<a href="{_esc(url)}" target="_blank" rel="noopener" class="card-url">{_esc(url)}</a>'
            f'<div class="card-meta">'
            f'<span class="status-badge" style="color:{color};border-color:{color}">{_esc(status_str)}</span>'
            f'<span class="card-title">{_esc(title)}</span>'
            f'</div>'
            f'{tech_badges}'
            f'</div>'
            f'</div>'
        )

    cards_block = "\n".join(cards_html)

    # ── صفحة HTML الكاملة ──
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>krecon :: screenshots</title>
<style>
/* ── إعادة التهيئة والأساسيات ── */
* {{ margin: 0; padding: 0; box-sizing: border-box; }}

body {{
    background: #1a1a2e;
    color: #e0e0e0;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    line-height: 1.6;
    padding: 0 16px;
}}

/* ── الحاوية الرئيسية ── */
.container {{
    max-width: 1280px;
    margin: 0 auto;
    padding-block: 32px;
}}

/* ── الرأس ── */
.header {{
    text-align: center;
    padding: 32px 20px 24px;
    border-bottom: 2px solid #00d4ff33;
    margin-bottom: 24px;
}}

.logo {{
    font-size: 2.4rem;
    font-weight: 800;
    letter-spacing: 3px;
    color: #00d4ff;
    text-transform: uppercase;
    margin-bottom: 4px;
}}

.logo span {{
    color: #ff1744;
}}

.meta {{
    color: #9e9e9e;
    font-size: 0.85rem;
    margin-top: 6px;
}}

.meta strong {{
    color: #e0e0e0;
}}

.stats {{
    display: flex;
    justify-content: center;
    gap: 24px;
    margin-top: 12px;
    flex-wrap: wrap;
}}

.stat-item {{
    font-size: 0.9rem;
}}

.stat-value {{
    color: #00d4ff;
    font-weight: 700;
}}

/* ── أزرار الفلترة ── */
.filters {{
    display: flex;
    justify-content: center;
    gap: 8px;
    margin-bottom: 24px;
    flex-wrap: wrap;
}}

.filter-btn {{
    background: #16213e;
    color: #e0e0e0;
    border: 1px solid #0f3460;
    padding: 8px 20px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 0.85rem;
    font-weight: 600;
    transition: all 0.15s;
    font-family: inherit;
}}

.filter-btn:hover {{
    border-color: #00d4ff;
    color: #00d4ff;
}}

.filter-btn.active {{
    background: #00d4ff;
    color: #1a1a2e;
    border-color: #00d4ff;
}}

/* ── شبكة البطاقات ── */
.grid {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 20px;
}}

@media (max-width: 960px) {{
    .grid {{
        grid-template-columns: repeat(2, 1fr);
    }}
}}

@media (max-width: 600px) {{
    .grid {{
        grid-template-columns: 1fr;
    }}
}}

/* ── البطاقة ── */
.card {{
    background: #16213e;
    border-radius: 12px;
    overflow: hidden;
    border: 1px solid #0f3460;
    transition: transform 0.15s, border-color 0.15s;
}}

.card:hover {{
    transform: translateY(-3px);
    border-color: #00d4ff44;
}}

.card.hidden {{
    display: none;
}}

.card-img {{
    width: 100%;
    height: 200px;
    object-fit: cover;
    object-position: top left;
    display: block;
    border-bottom: 1px solid #0f3460;
    background: #0d1117;
}}

/* ── العنصر البديل عند غياب الصورة ── */
.card-placeholder {{
    width: 100%;
    height: 200px;
    background: #0d1117;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    border-bottom: 1px solid #0f3460;
    gap: 8px;
}}

.placeholder-icon {{
    font-size: 2rem;
    color: #0f3460;
}}

.placeholder-text {{
    font-size: 0.8rem;
    color: #555;
}}

/* ── محتوى البطاقة ── */
.card-body {{
    padding: 14px 16px 16px;
}}

.card-url {{
    color: #00d4ff;
    text-decoration: none;
    font-size: 0.82rem;
    word-break: break-all;
    display: block;
    margin-bottom: 8px;
    line-height: 1.4;
}}

.card-url:hover {{
    text-decoration: underline;
}}

.card-meta {{
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 8px;
}}

.status-badge {{
    font-size: 0.75rem;
    font-weight: 700;
    padding: 2px 8px;
    border: 1px solid;
    border-radius: 6px;
    white-space: nowrap;
}}

.card-title {{
    font-size: 0.8rem;
    color: #9e9e9e;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
    min-width: 0;
}}

/* ── شارات التقنيات ── */
.card-tech {{
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
}}

.tech-badge {{
    display: inline-block;
    padding: 1px 8px;
    border-radius: 10px;
    font-size: 0.7rem;
    font-weight: 600;
    background: #7c4dff22;
    color: #b388ff;
    border: 1px solid #7c4dff44;
}}

/* ── التذييل ── */
.footer {{
    text-align: center;
    padding: 24px 16px;
    color: #9e9e9e;
    font-size: 0.85rem;
    border-top: 1px solid #0f346033;
    margin-top: 24px;
}}

.footer strong {{
    color: #00d4ff;
}}
</style>
</head>
<body>
<div class="container">

<div class="header">
    <div class="logo">k<span>recon</span></div>
    <div class="meta">
        Screenshot Gallery &mdash;
        Scan date: <strong>{now}</strong>
        &bull; Researcher: <strong>@{handle}</strong>
    </div>
    <div class="stats">
        <span class="stat-item">Hosts: <span class="stat-value">{total}</span></span>
        <span class="stat-item">Captured: <span class="stat-value">{captured}</span></span>
    </div>
</div>

<div class="filters">
    <button class="filter-btn active" data-filter="all">All ({total})</button>
    <button class="filter-btn" data-filter="200">200</button>
    <button class="filter-btn" data-filter="3xx">3xx</button>
    <button class="filter-btn" data-filter="4xx">4xx</button>
</div>

<div class="grid">
{cards_block}
</div>

<div class="footer">
    Generated by <strong>krecon</strong> &mdash;
    @{handle} &bull; {now}
</div>

</div>

<script>
/* ── منطق الفلترة ── */
(function() {{
    var btns = document.querySelectorAll('.filter-btn');
    var cards = document.querySelectorAll('.card');

    btns.forEach(function(btn) {{
        btn.addEventListener('click', function() {{
            /* تحديث الزر النشط */
            btns.forEach(function(b) {{ b.classList.remove('active'); }});
            btn.classList.add('active');

            var f = btn.getAttribute('data-filter');

            cards.forEach(function(card) {{
                if (f === 'all' || card.getAttribute('data-status') === f) {{
                    card.classList.remove('hidden');
                }} else {{
                    card.classList.add('hidden');
                }}
            }});
        }});
    }});
}})();
</script>
</body>
</html>"""

    return page


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(live_urls: list[str], output_dir: str, config: dict) -> str:
    """
    التقاط صور للمواقع الحية وتوليد معرض HTML
    يستخدم gowitness أولا، ثم cutycapt، ثم يولد معرضا بدون صور كاحتياط
    يعيد مسار ملف المعرض HTML
    """
    print("[*] Starting screenshot capture")

    if not live_urls:
        print("[!] No live URLs provided, skipping screenshots")
        return ""

    # ── إنشاء مجلد الإخراج ──
    shots_dir = os.path.join(output_dir, "screenshots")
    Path(shots_dir).mkdir(parents=True, exist_ok=True)

    # ── تحديد العدد إلى الحد الأقصى ──
    if len(live_urls) > _MAX_SCREENSHOTS:
        print(f"[*] Limiting to {_MAX_SCREENSHOTS} URLs (total: {len(live_urls)})")
        urls = live_urls[:_MAX_SCREENSHOTS]
    else:
        urls = live_urls

    # ── حفظ قائمة الروابط ──
    urls_file = os.path.join(shots_dir, "urls.txt")
    Path(urls_file).write_text("\n".join(urls) + "\n")
    print(f"[+] URL list saved to {urls_file}")

    # ── محاولة الالتقاط بالأدوات المتاحة ──
    has_screenshots = False

    if _have("gowitness"):
        has_screenshots = _run_gowitness(urls_file, shots_dir)
    else:
        print("[*] gowitness not found in PATH")

    if not has_screenshots and _have("cutycapt"):
        has_screenshots = _run_cutycapt(urls, shots_dir)
    elif not has_screenshots:
        print("[*] cutycapt not found in PATH")

    if not has_screenshots:
        print("[*] No screenshot tool available, generating gallery from httpx data only")

    # ── ربط الصور بالروابط ──
    screenshot_map: dict[str, str] = {}
    if has_screenshots:
        screenshot_map = _map_screenshots(shots_dir, urls)
        print(f"[+] Mapped {len(screenshot_map)} screenshots to URLs")

    # ── تحميل بيانات httpx للعناوين والتقنيات ──
    httpx_data = _load_httpx_data(shots_dir)

    # ── توليد المعرض ──
    gallery_html = _build_gallery(urls, shots_dir, screenshot_map, httpx_data, config)

    gallery_path = os.path.join(shots_dir, "gallery.html")
    Path(gallery_path).write_text(gallery_html, encoding="utf-8")

    print(f"[+] Gallery saved to {gallery_path}")
    print(f"[+] Open in browser: file://{os.path.abspath(gallery_path)}")

    return gallery_path
