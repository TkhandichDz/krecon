"""
krecon :: nucleiscan
فحص المضيفين الحيين بحثا عن ثغرات معروفة باستخدام nuclei
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


# ── ألوان مؤشرات الخطورة ─────────────────────────────────────

_SEVERITY_BADGE = {
    "critical": "\U0001f534 CRITICAL",
    "high":     "\U0001f7e0 HIGH",
    "medium":   "\U0001f7e1 MEDIUM",
    "low":      "\U0001f535 LOW",
    "info":     "ℹ️  INFO",
}

# ترتيب الأولويات للعرض (الأعلى خطورة أولا)
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


# ── تحليل مخرجات JSONL من nuclei ────────────────────────────

def _parse_jsonl(raw: str) -> list[dict]:
    """
    تحليل كل سطر JSON من مخرجات nuclei
    واستخراج الحقول المطلوبة في قاموس موحد
    """
    findings: list[dict] = []

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            # تجاهل الأسطر غير الصالحة
            continue

        # استخراج الحقول من بنية nuclei
        template_id = obj.get("template-id", obj.get("templateID", ""))
        matched_at = obj.get("matched-at", obj.get("matched", ""))
        info = obj.get("info", {})
        severity = info.get("severity", "unknown").lower()
        name = info.get("name", template_id)

        # رابط الهدف — matched-at أو host
        url = matched_at or obj.get("host", "")

        findings.append({
            "url": url,
            "template_id": template_id,
            "severity": severity,
            "matched_at": matched_at,
            "info": name,
        })

    return findings


# ── حفظ الملخص بصيغة نصية مقروءة ─────────────────────────────

def _write_summary(findings: list[dict], output_dir: str) -> Path:
    """
    كتابة ملخص النتائج بصيغة نصية مرتبة حسب الخطورة
    """
    summary_path = Path(output_dir) / "nuclei_summary.txt"
    lines: list[str] = []

    lines.append("=" * 60)
    lines.append("  NUCLEI SCAN SUMMARY")
    lines.append("=" * 60)
    lines.append("")

    if not findings:
        lines.append("No vulnerabilities found.")
        summary_path.write_text("\n".join(lines) + "\n")
        return summary_path

    # تجميع حسب الخطورة
    by_severity: dict[str, list[dict]] = {}
    for f in findings:
        sev = f["severity"]
        by_severity.setdefault(sev, []).append(f)

    # إحصائيات عامة
    total = len(findings)
    lines.append(f"Total findings: {total}")
    for sev in _SEVERITY_ORDER:
        count = len(by_severity.get(sev, []))
        if count:
            badge = _SEVERITY_BADGE.get(sev, sev.upper())
            lines.append(f"  {badge}: {count}")
    lines.append("")

    # تفاصيل كل خطورة
    for sev in _SEVERITY_ORDER:
        items = by_severity.get(sev, [])
        if not items:
            continue

        badge = _SEVERITY_BADGE.get(sev, sev.upper())
        lines.append("-" * 60)
        lines.append(f"  {badge} ({len(items)})")
        lines.append("-" * 60)

        for f in items:
            lines.append(f"  [{f['template_id']}] {f['info']}")
            lines.append(f"    -> {f['matched_at']}")
        lines.append("")

    summary_path.write_text("\n".join(lines) + "\n")
    return summary_path


# ── طباعة النتائج ملونة في الطرفية ───────────────────────────

def _print_findings(findings: list[dict]) -> None:
    """عرض النتائج مرتبة حسب الخطورة مع مؤشرات لونية"""
    # تجميع حسب الخطورة
    by_severity: dict[str, list[dict]] = {}
    for f in findings:
        sev = f["severity"]
        by_severity.setdefault(sev, []).append(f)

    for sev in _SEVERITY_ORDER:
        items = by_severity.get(sev, [])
        if not items:
            continue

        badge = _SEVERITY_BADGE.get(sev, sev.upper())
        print(f"\n  {badge} ({len(items)}):")

        for f in items:
            print(f"    [{f['template_id']}] {f['info']}")
            print(f"      -> {f['matched_at']}")


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(
    live_urls: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    تشغيل nuclei على المضيفين الحيين لاكتشاف الثغرات المعروفة
    يحفظ النتائج بصيغة JSONL وملخص نصي في output_dir
    يعيد قائمة من القواميس تحتوي على تفاصيل كل ثغرة
    """
    if not live_urls:
        print("[*] No live URLs to scan, skipping nuclei")
        return []

    # ── التحقق من وجود nuclei ──
    if not _have("nuclei"):
        print("[!] WARNING: nuclei is not installed or not in PATH")
        print("[!] Install it: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
        return []

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # ── قراءة الإعدادات ──
    rate = config.get("rate_limit", 5)
    conc = config.get("concurrency", 3)
    handle = config.get("handle", "krecon")
    ua = f"Mozilla/5.0 (krecon/{handle})"

    print(f"[*] Starting nuclei scan ({len(live_urls)} targets, rate={rate}/s, concurrency={conc})")

    # ── كتابة قائمة الروابط في ملف مؤقت ──
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".txt", prefix="krecon_nuclei_")
    try:
        with os.fdopen(tmp_fd, "w") as fh:
            fh.write("\n".join(live_urls) + "\n")

        # ── بناء أمر nuclei ──
        cmd = [
            "nuclei",
            "-l", tmp_path,
            "-severity", "low,medium,high,critical",
            "-rl", str(rate),
            "-c", str(conc),
            "-timeout", "10",
            "-retries", "1",
            "-jsonl",
            "-silent",
            "-header", f"User-Agent: {ua}",
        ]

        # دعم البروكسي إن وُجد في الإعدادات
        proxy_url = config.get("_proxy_url", "")
        if proxy_url:
            cmd.extend(["-proxy", proxy_url])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1800,  # نصف ساعة كحد أقصى
        )

    except subprocess.TimeoutExpired:
        print("[!] nuclei timed out after 30 minutes")
        return []
    except Exception as exc:
        print(f"[!] nuclei error: {exc}")
        return []
    finally:
        # حذف الملف المؤقت
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    # ── حفظ المخرجات الخام بصيغة JSONL ──
    raw_output = proc.stdout or ""
    raw_path = out / "nuclei.jsonl"
    raw_path.write_text(raw_output)

    # ── تحليل النتائج ──
    findings = _parse_jsonl(raw_output)

    # ── حفظ الملخص النصي ──
    summary_path = _write_summary(findings, output_dir)

    # ── طباعة الملخص في الطرفية ──
    total = len(findings)
    if total == 0:
        print("[*] nuclei finished — no vulnerabilities found")
    else:
        # عد كل مستوى خطورة
        counts = Counter(f["severity"] for f in findings)
        parts = []
        for sev in _SEVERITY_ORDER:
            c = counts.get(sev, 0)
            if c:
                badge = _SEVERITY_BADGE.get(sev, sev.upper())
                parts.append(f"{badge}: {c}")

        print(f"[+] nuclei found {total} findings:")
        for p in parts:
            print(f"    {p}")

        # عرض تفاصيل كل نتيجة
        _print_findings(findings)

    print(f"[+] Raw output saved to {raw_path}")
    print(f"[+] Summary saved to {summary_path}")

    return findings
