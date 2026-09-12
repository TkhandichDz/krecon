#!/usr/bin/env python3
"""
krecon — أداة recon احترافيّة لصيد الباونتي
Usage:
    krecon.py <target>                 # تشغيل كامل
    krecon.py <target> --modules subs,live,urls   # موديولات محدّدة
    krecon.py <target> --scope scope.txt          # نطاق صريح
    krecon.py <target> --proxy http://127.0.0.1:8080  # عبر Burp
    krecon.py <target> --aggressive               # معدّل أعلى
    krecon.py <target> --passive-only              # passive فقط (لا يلمس الهدف)
"""
import argparse
import os
import sys
import time
from pathlib import Path

# إلغاء التخزين المؤقّت للمخرجات (flush فوري)
os.environ["PYTHONUNBUFFERED"] = "1"

try:
    import yaml
except ImportError:
    # YAML غير مثبّت — نستخدم إعدادات افتراضيّة
    yaml = None

# إضافة مجلّد الموديولات
sys.path.insert(0, str(Path(__file__).parent))

from modules import subdomains, livehosts, urls, jsanalyzer, classifier, techdetect, proxy
try:
    from modules import reporter
except ImportError:
    reporter = None
try:
    from modules import nucleiscan
except ImportError:
    nucleiscan = None
try:
    from modules import portscan
except ImportError:
    portscan = None
try:
    from modules import fuzzer
except ImportError:
    fuzzer = None
try:
    from modules import screenshot
except ImportError:
    screenshot = None
try:
    from modules import originip
except ImportError:
    originip = None

# ────────────────────────────────────────────────
# ثوابت ومساعدات
# ────────────────────────────────────────────────

VERSION = "2.0.0"
BANNER = f"""
\033[96m    ██╗  ██╗ ██████╗     ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
    ██║ ██╔╝ ██╔══██╗    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
    █████╔╝  ██║  ██║    ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
    ██╔═██╗  ██║  ██║    ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
    ██║  ██╗ ██████╔╝    ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
    ╚═╝  ╚═╝ ╚═════╝     ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝\033[0m
\033[36m              ── v{VERSION} ── @Kadi Dz ──\033[0m
\033[95m               ꓘD Recon — Bug Bounty Recon Tool\033[0m
"""

# الموديولات المتاحة بالترتيب
ALL_MODULES = ["subs", "live", "ports", "origin", "urls", "js", "classify", "tech", "nuclei", "fuzz", "screen", "report"]

# أسماء الموديولات المختصرة إلى الكاملة
MODULE_MAP = {
    "subs": "subdomains",
    "live": "livehosts",
    "urls": "urls",
    "js": "jsanalyzer",
    "classify": "classifier",
    "tech": "techdetect",
    "report": "reporter",
}


def load_config(config_path: str = None) -> dict:
    """تحميل الإعدادات من ملفّ YAML أو إرجاع الافتراضيّات."""
    defaults = {
        "handle": "kadi",
        "rate_limit": 5,
        "concurrency": 3,
        "delay_ms": 300,
        "timeout": 15,
        "proxy": None,
        "output_dir": "recon",
        "report_format": "html",
        "scope_hosts": [],
    }
    if yaml is None:
        return defaults
    try:
        path = config_path or str(Path(__file__).parent / "config.yaml")
        if os.path.exists(path):
            with open(path) as f:
                user = yaml.safe_load(f) or {}
            defaults.update({k: v for k, v in user.items() if v is not None})
    except Exception:
        pass
    return defaults


def load_scope(scope_file: str) -> list:
    """تحميل نطاق صريح من ملفّ (سطر لكلّ مضيف)."""
    if not scope_file or not os.path.exists(scope_file):
        return []
    with open(scope_file) as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.startswith("#")
        ]


def normalize_target(target: str) -> str:
    """تطبيع اسم الهدف: إزالة البروتوكول والشرطة المائلة."""
    target = target.strip()
    for prefix in ("http://", "https://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.rstrip("/").rstrip(".")
    return target


def elapsed(start: float) -> str:
    """حساب الوقت المنقضي بصيغة مقروءة."""
    s = int(time.time() - start)
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m {s % 60}s"


# ────────────────────────────────────────────────
# التشغيل الرئيسي
# ────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="krecon — Bug Bounty Recon Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example: krecon.py example.com --modules subs,live,urls,js",
    )
    parser.add_argument("target", help="target domain (e.g. example.com)")
    parser.add_argument(
        "--modules", "-m",
        help=f"comma-separated modules to run (default: all). Available: {','.join(ALL_MODULES)}",
        default=None,
    )
    parser.add_argument("--scope", "-s", help="scope file (host per line)")
    parser.add_argument("--config", "-c", help="config YAML file")
    parser.add_argument("--proxy", "-x", help="proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--handle", "-u", help="researcher handle")
    parser.add_argument(
        "--aggressive", "-a",
        action="store_true",
        help="aggressive mode (rate=30, conc=10)",
    )
    parser.add_argument(
        "--passive-only", "-p",
        action="store_true",
        help="passive only — no requests to target (subs + archive URLs only)",
    )
    parser.add_argument("--tor", "-T", action="store_true", help="route through Tor (auto-rotating IP)")
    parser.add_argument("--check-ip", action="store_true", help="show current IP and exit")
    parser.add_argument("--version", "-V", action="version", version=f"krecon {VERSION}")

    args = parser.parse_args()

    # بانر — صورة ASCII art إن وُجدت banner.png، وإلّا نصّ
    from modules.asciibanner import show as show_banner
    show_banner(VERSION)

    # تحميل الإعدادات
    config = load_config(args.config)

    # تطبيق أعلام سطر الأوامر
    if args.proxy:
        config["proxy"] = args.proxy
    if args.handle:
        config["handle"] = args.handle
    if args.aggressive:
        config["rate_limit"] = 30
        config["concurrency"] = 10
        config["delay_ms"] = 0
    if args.tor:
        if "tor" not in config:
            config["tor"] = {}
        config["tor"]["enabled"] = True

    # تطبيع الهدف
    domain = normalize_target(args.target)

    # نطاق صريح
    scope_hosts = load_scope(args.scope)
    if scope_hosts:
        config["scope_hosts"] = scope_hosts

    # مجلّد المخرجات
    output_dir = os.path.join(config["output_dir"], domain)
    os.makedirs(output_dir, exist_ok=True)

    # الموديولات المطلوبة
    if args.passive_only:
        modules_to_run = ["subs", "urls", "classify", "report"]
    elif args.modules:
        modules_to_run = [m.strip() for m in args.modules.split(",")]
    else:
        modules_to_run = ALL_MODULES

    # تهيئة البروكسي
    config = proxy.init(config)

    # فحص IP فقط
    if args.check_ip:
        ip = proxy.get_ip(config)
        print(f"[*] current IP: {ip}")
        sys.exit(0)

    # طباعة ملخّص البدء
    from modules.colors import value, info, CYAN, GREEN, YELLOW, RESET, BOLD
    print(value("target", domain))
    print(value("output", f"{output_dir}/"))
    print(value("handle", config['handle']))
    print(value("rate", f"{config['rate_limit']} req/s | conc {config['concurrency']} | delay {config['delay_ms']}ms"))
    if config.get("proxy"):
        print(value("proxy", config['proxy']))
    if scope_hosts:
        print(value("scope", f"{len(scope_hosts)} hosts from {args.scope}"))
    if args.passive_only:
        print(value("mode", f"{YELLOW}PASSIVE ONLY{RESET}"))
    print(value("modules", f"{GREEN}{', '.join(modules_to_run)}{RESET}"))
    print()

    start_time = time.time()
    results = {}

    # ── 1. تعداد الفروع ──
    if "subs" in modules_to_run:
        from modules.colors import header
        print(header("[1] Subdomain Enumeration"))
        if scope_hosts:
            # نطاق صريح: لا تعداد
            results["subdomains"] = scope_hosts
            print(f"[+] using scope file: {len(scope_hosts)} hosts")
        else:
            results["subdomains"] = subdomains.run(domain, output_dir, config)
        print()

    # ── 2. فحص المضيفات الحيّة ──
    if "live" in modules_to_run and not args.passive_only:
        print(header("[2] Live Host Discovery"))
        subs = results.get("subdomains", [])
        results["live_hosts"] = livehosts.run(subs, output_dir, config)
        results["live_urls"] = [h["url"] for h in results["live_hosts"] if h.get("url")]
        print()

    # ── 2b. فحص المنافذ ──
    if "ports" in modules_to_run and not args.passive_only:
        print(header("[2b] Port Scanning"))
        if portscan:
            subs = results.get("subdomains", [])
            results["ports"] = portscan.run(subs, output_dir, config)
        else:
            print("[!] portscan module not available — skipping")
        print()

    # ── 2c. Origin IP Discovery ──
    if "origin" in modules_to_run and not args.passive_only:
        print(header("[2c] Origin IP Discovery (Cloudflare Bypass)"))
        if originip:
            subs = results.get("subdomains", [])
            results["origin"] = originip.run(domain, subs, output_dir, config)
        else:
            print("[!] originip module not available")
        print()

    # ── 3. اكتشاف الروابط ──
    if "urls" in modules_to_run:
        print(header("[3] URL Discovery"))
        live = results.get("live_urls", results.get("subdomains", [domain]))
        results["urls"] = urls.run(live, output_dir, config)
        print()

    # ── 4. تحليل JavaScript ──
    if "js" in modules_to_run and not args.passive_only:
        print(header("[4] JavaScript Analysis"))
        all_urls = results.get("urls", [])
        results["js_analysis"] = jsanalyzer.run(all_urls, output_dir, config)
        print()

    # ── 5. تصنيف الروابط ──
    if "classify" in modules_to_run:
        print(header("[5] URL Classification"))
        all_urls = results.get("urls", [])
        results["classifications"] = classifier.run(all_urls, output_dir, config)
        print()

    # ── 6. كشف التقنيّات ──
    if "tech" in modules_to_run and not args.passive_only:
        print(header("[6] Technology Detection"))
        live = results.get("live_urls", [])
        results["tech_probes"] = techdetect.run(live, output_dir, config)
        print()

    # ── 7. Nuclei scan ──
    if "nuclei" in modules_to_run and not args.passive_only:
        print(header("[7] Nuclei Vulnerability Scan"))
        if nucleiscan:
            live = results.get("live_urls", [])
            results["nuclei"] = nucleiscan.run(live, output_dir, config)
        else:
            print("[!] nucleiscan module not available — skipping")
        print()

    # ── 8. Fuzzing ──
    if "fuzz" in modules_to_run and not args.passive_only:
        print(header("[8] Directory & File Fuzzing"))
        if fuzzer:
            live = results.get("live_urls", [])
            results["fuzz"] = fuzzer.run(live, output_dir, config)
        else:
            print("[!] fuzzer module not available — skipping")
        print()

    # ── 9. Screenshots ──
    if "screen" in modules_to_run and not args.passive_only:
        print(header("[9] Screenshots & Gallery"))
        if screenshot:
            live = results.get("live_urls", [])
            results["screenshots"] = screenshot.run(live, output_dir, config)
        else:
            print("[!] screenshot module not available — skipping")
        print()

    # ── 10. التقرير ──
    if "report" in modules_to_run:
        print("=" * 56)
        print("[7] Report Generation")
        print("=" * 56)
        if reporter:
            report_path = reporter.run(domain, output_dir, results, config)
            print(f"[+] report saved: {report_path}")
        else:
            print("[!] reporter module not available — skipping HTML report")
        print()

    # ── ملخّص نهائي ──
    from modules.colors import summary_header, count, hunt_tip, CYAN, GREEN, RED, YELLOW, WHITE, DIM, RESET, BOLD
    total_time = elapsed(start_time)
    print(summary_header(f"ꓘD Recon complete — {domain} ({total_time})"))
    print(count("subdomains", len(results.get('subdomains', []))))
    print(count("live hosts", len(results.get('live_hosts', []))))
    print(count("urls", len(results.get('urls', []))))

    js = results.get("js_analysis", {})
    if js:
        print(count("js endpoints", len(js.get('endpoints', []))))
        sec_count = len(js.get('secrets', []))
        if sec_count > 0:
            print(f"  {RED}{BOLD}secrets       : {sec_count}{RESET}")
        else:
            print(count("secrets", 0))
        print(count("internal", len(js.get('internal_urls', []))))

    cl = results.get("classifications", {})
    if cl:
        for cat, items in sorted(cl.items()):
            if items:
                print(count(f"gf/{cat}", len(items)))

    nuclei_results = results.get("nuclei", [])
    if nuclei_results:
        print(f"  {RED}nuclei       : {len(nuclei_results)} findings{RESET}")

    ports = results.get("ports", [])
    if ports:
        print(count("open ports", len(ports)))

    fuzz_results = results.get("fuzz", [])
    if fuzz_results:
        print(count("fuzz finds", len(fuzz_results)))

    print()
    print(f"  {CYAN}output dir{RESET}   : {WHITE}{output_dir}/{RESET}")
    if "report" in modules_to_run:
        print(f"  {CYAN}report{RESET}       : {WHITE}{output_dir}/report.html{RESET}")
    print()
    print(f"  {CYAN}{BOLD}Start manual hunting (Burp):{RESET}")
    print(hunt_tip(f"{output_dir}/gf/idor.txt", "highest chance"))
    print(hunt_tip(f"{output_dir}/js_analysis/", "endpoints + secrets"))
    print(hunt_tip(f"{output_dir}/tech_summary.txt", "exposed tech"))
    print()


if __name__ == "__main__":
    main()
