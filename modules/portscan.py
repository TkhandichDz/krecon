"""
krecon :: portscan
فحص المنافذ المفتوحة على المضيفات المكتشفة — naabu أولا ثم nmap ثم مقبس بايثون
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
from pathlib import Path


# ── المنافذ الشائعة للاحتياط بدون أدوات خارجية ──────────────
# أهم 22 منفذ يفوتها الفحص المعتمد على HTTP فقط
_TOP_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 993, 995, 1433, 3306, 3389, 5432,
    6379, 8080, 8443, 27017,
]

# ── تصنيف الخدمات حسب رقم المنفذ ────────────────────────────
_SERVICE_MAP: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

# ── المنافذ غير HTTP التي يغفلها الفحص العادي ─────────────────
# قواعد البيانات — خطورة عالية
_DB_PORTS: set[int] = {3306, 5432, 6379, 27017, 1433}
# إدارة — خطورة متوسطة
_ADMIN_PORTS: set[int] = {22, 3389, 445, 135, 139, 23}
# بريد — خطورة منخفضة
_MAIL_PORTS: set[int] = {25, 110, 143, 993, 995}


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


def _service_for_port(port: int) -> str:
    """إرجاع اسم الخدمة المعروفة لمنفذ معيّن أو unknown"""
    return _SERVICE_MAP.get(port, "unknown")


def _highlight(port: int) -> str:
    """إرجاع رمز التنبيه حسب تصنيف المنفذ"""
    if port in _DB_PORTS:
        # قواعد بيانات مكشوفة — أولوية قصوى
        return "\U0001f534"   # دائرة حمراء
    if port in _ADMIN_PORTS:
        # خدمات إدارية — أولوية عالية
        return "\U0001f7e0"   # دائرة برتقالية
    if port in _MAIL_PORTS:
        # خدمات بريد — أولوية متوسطة
        return "\U0001f7e1"   # دائرة صفراء
    return ""


# ── فحص عبر naabu (الأسرع) ──────────────────────────────────

def _run_naabu(
    subdomains: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    تشغيل naabu على قائمة المضيفات
    يعيد قائمة من القواميس بمفاتيح host, port, service, state
    """
    rate = config.get("rate_limit", 5)

    # كتابة قائمة المضيفات إلى ملف مؤقت
    in_path = Path(output_dir) / ".naabu_input.txt"
    in_path.write_text("\n".join(subdomains) + "\n")

    cmd = [
        "naabu",
        "-list", str(in_path),
        "-top-ports", "1000",
        "-silent",
        "-rate", str(rate),
        "-json",
    ]

    # إضافة أعلام البروكسي إن وُجد
    proxy_url = config.get("_proxy_url")
    if proxy_url:
        cmd.extend(["-proxy", proxy_url])

    print(f"[*] Running naabu ({len(subdomains)} hosts, rate={rate}) ...")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,  # عشر دقائق كحدّ أقصى
        )
    except subprocess.TimeoutExpired:
        print("[!] naabu timed out after 10 minutes")
        return []
    except Exception as exc:
        print(f"[!] naabu error: {exc}")
        return []
    finally:
        # حذف ملف الإدخال المؤقت
        in_path.unlink(missing_ok=True)

    results: list[dict] = []

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue

        # تحليل سطر JSON من naabu
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        host = obj.get("host", obj.get("ip", ""))
        port = int(obj.get("port", 0))
        if not host or not port:
            continue

        results.append({
            "host": host,
            "port": port,
            "service": _service_for_port(port),
            "state": "open",
        })

    print(f"[+] naabu found {len(results)} open ports")
    return results


# ── فحص عبر nmap (احتياطي أول) ───────────────────────────────

def _run_nmap(
    subdomains: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    تشغيل nmap بصيغة Grepable على قائمة المضيفات
    يُستخدم كاحتياط أول عند عدم توفر naabu
    """
    # nmap يقبل عدة مضيفات كوسائط
    cmd = [
        "nmap",
        "-sS",                # فحص SYN — سريع وأقل ضوضاء
        "-T3",                # سرعة متوسطة
        "--top-ports", "1000",
        "-oG", "-",           # إخراج Grepable إلى stdout
    ] + subdomains

    print(f"[*] Running nmap ({len(subdomains)} hosts, SYN scan, top 1000) ...")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=900,  # خمس عشرة دقيقة — nmap أبطأ
        )
    except subprocess.TimeoutExpired:
        print("[!] nmap timed out after 15 minutes")
        return []
    except Exception as exc:
        print(f"[!] nmap error: {exc}")
        return []

    results: list[dict] = []

    # تحليل سطور nmap -oG
    # الصيغة: Host: <ip> (<hostname>)	Ports: <port>/<state>/<proto>/<owner>/<service>/...
    port_re = re.compile(r"(\d+)/open/tcp//([^/]*)/")

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # استخراج اسم المضيف أو العنوان
        host_match = re.match(r"Host:\s+(\S+)\s+\(([^)]*)\)", line)
        if not host_match:
            continue
        ip = host_match.group(1)
        hostname = host_match.group(2) or ip
        host = hostname if hostname else ip

        # استخراج المنافذ المفتوحة
        for port_match in port_re.finditer(line):
            port = int(port_match.group(1))
            svc_name = port_match.group(2).strip()

            results.append({
                "host": host,
                "port": port,
                "service": svc_name if svc_name else _service_for_port(port),
                "state": "open",
            })

    print(f"[+] nmap found {len(results)} open ports")
    return results


# ── فحص بمقبس بايثون (احتياطي أخير) ─────────────────────────

def _scan_socket(
    subdomains: list[str],
    config: dict,
) -> list[dict]:
    """
    فحص يدوي باستخدام مقبس TCP عند عدم توفر أي أداة خارجية
    يفحص أهم 22 منفذ فقط — بطيء لكن لا يحتاج شيئا خارجيا
    """
    timeout = config.get("timeout", 3)
    total = len(subdomains) * len(_TOP_PORTS)

    print(f"[*] Python socket fallback ({len(subdomains)} hosts x "
          f"{len(_TOP_PORTS)} ports = {total} checks, timeout={timeout}s) ...")
    print("[*] This is slow — install naabu or nmap for faster scans")

    results: list[dict] = []
    checked = 0

    for host in subdomains:
        # استخراج اسم النطاق بدون بروتوكول أو مسار
        clean_host = host.split("://")[-1].split("/")[0].split(":")[0]
        if not clean_host:
            continue

        for port in _TOP_PORTS:
            checked += 1

            # طباعة تقدم كلّ 100 فحص
            if checked % 100 == 0 or checked == total:
                print(f"[*] Progress: {checked}/{total}")

            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((clean_host, port))
                sock.close()

                if result == 0:
                    results.append({
                        "host": clean_host,
                        "port": port,
                        "service": _service_for_port(port),
                        "state": "open",
                    })
            except (socket.gaierror, socket.timeout, OSError):
                # فشل DNS أو انتهاء المهلة — المنفذ مغلق أو المضيف لا يستجيب
                continue

    print(f"[+] Socket scan found {len(results)} open ports")
    return results


# ── عرض النتائج مع تمييز المنافذ الحرجة ──────────────────────

def _print_results(results: list[dict]) -> None:
    """طباعة النتائج مع تمييز المنافذ غير HTTP التي تفوتها أدوات الويب"""
    if not results:
        return

    # تجميع المنافذ حسب المضيف لعرض أنظف
    by_host: dict[str, list[dict]] = {}
    for r in results:
        by_host.setdefault(r["host"], []).append(r)

    # إحصائيات المنافذ الحرجة
    db_count = sum(1 for r in results if r["port"] in _DB_PORTS)
    admin_count = sum(1 for r in results if r["port"] in _ADMIN_PORTS)
    mail_count = sum(1 for r in results if r["port"] in _MAIL_PORTS)

    # تنبيهات المنافذ الخطيرة
    if db_count:
        print(f"\n[!] \U0001f534 {db_count} exposed database port(s) "
              f"(MySQL/PostgreSQL/Redis/MongoDB/MSSQL)")
    if admin_count:
        print(f"[!] \U0001f7e0 {admin_count} exposed admin port(s) "
              f"(SSH/RDP/SMB/Telnet)")
    if mail_count:
        print(f"[!] \U0001f7e1 {mail_count} exposed mail port(s) "
              f"(SMTP/POP3/IMAP)")

    print()
    for host, ports in sorted(by_host.items()):
        print(f"  {host}")
        for p in sorted(ports, key=lambda x: x["port"]):
            icon = _highlight(p["port"])
            prefix = f"  {icon} " if icon else "    "
            print(f"{prefix}{p['port']}/tcp  {p['service']}")


# ── النقطة الرئيسية ─────────────────────────────────────────

def run(
    subdomains: list[str],
    output_dir: str,
    config: dict,
) -> list[dict]:
    """
    فحص المنافذ المفتوحة على قائمة المضيفات
    يستخدم naabu أولا (الأسرع) ثم nmap ثم مقبس بايثون كاحتياط أخير
    يحفظ النتائج في ports.txt و ports_detail.json ويعيد قائمة القواميس
    """
    if not subdomains:
        print("[*] No hosts to scan, skipping port scan")
        return []

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    print(f"[*] Starting port scan for {len(subdomains)} host(s)")

    # ── اختيار الأداة بالترتيب: naabu → nmap → مقبس ──
    if _have("naabu"):
        results = _run_naabu(subdomains, output_dir, config)
    elif _have("nmap"):
        print("[*] naabu not found, falling back to nmap")
        results = _run_nmap(subdomains, output_dir, config)
    else:
        print("[*] naabu and nmap not found, falling back to Python socket scan")
        results = _scan_socket(subdomains, config)

    # ── إزالة التكرار (نفس المضيف:المنفذ) ──
    seen: set[str] = set()
    unique: list[dict] = []
    for r in results:
        key = f"{r['host']}:{r['port']}"
        if key not in seen:
            seen.add(key)
            unique.append(r)
    results = unique

    # ── حفظ ports.txt بصيغة host:port ──
    ports_txt = out / "ports.txt"
    lines = [f"{r['host']}:{r['port']}" for r in results]
    ports_txt.write_text("\n".join(lines) + "\n" if lines else "")

    # ── حفظ ports_detail.json بالتفاصيل الكاملة ──
    detail_path = out / "ports_detail.json"
    detail_path.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")

    # ── طباعة ملخّص مع تمييز المنافذ الحرجة ──
    print(f"\n[+] {len(results)} open port(s) across {len(set(r['host'] for r in results))} host(s)")
    _print_results(results)

    if results:
        print(f"\n[+] Host:port list saved to {ports_txt}")
        print(f"[+] Full details saved to {detail_path}")

    return results
