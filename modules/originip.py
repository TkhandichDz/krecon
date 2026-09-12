"""
krecon :: originip
كشف IP الأصلي خلف Cloudflare/CDN عبر 7 تقنيّات مختلفة
ثمّ التحقّق من أنّه يخدم الموقع فعلًا (bypass مؤكّد)

التقنيّات:
  1. MX Records    → خادم البريد غالبًا على نفس IP الأصلي
  2. SPF/TXT       → سجلّ SPF يحوي IP الخادم صراحةً
  3. Subdomains    → بعض الفروع ليست خلف CDN (mail, ftp, cpanel, dev...)
  4. DNS History   → IP القديم قبل تفعيل Cloudflare (SecurityTrails)
  5. SSL Cert      → شهادة SSL على IP تكشف النطاق
  6. HTTP Headers  → بعض الخوادم تسرّب IP في headers
  7. Reverse IP    → مواقع أخرى على نفس السيرفر
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


# ── مساعدات ──────────────────────────────────────────────────

def _have(tool: str) -> bool:
    """تحقّق من وجود الأداة في المسار"""
    return shutil.which(tool) is not None


def _dig(record_type: str, domain: str) -> list[str]:
    """استعلام DNS عبر dig"""
    try:
        r = subprocess.run(
            ["dig", "+short", record_type, domain],
            capture_output=True, text=True, timeout=15,
        )
        return [line.strip() for line in r.stdout.splitlines() if line.strip()]
    except Exception:
        return []


def _resolve(hostname: str) -> str | None:
    """حلّ اسم النطاق إلى IP"""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def _fetch(url: str, headers: dict = None, timeout: int = 10) -> tuple[int, dict, str]:
    """جلب URL وإرجاع (status, headers, body)"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"User-Agent": "Mozilla/5.0 (compatible; krecon/2.0; security-research)"}
    if headers:
        hdrs.update(headers)
    try:
        req = urllib.request.Request(url, headers=hdrs)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        r = opener.open(req, timeout=timeout)
        body = r.read().decode("utf-8", errors="replace")[:5000]
        return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), ""
    except Exception:
        return 0, {}, ""


def _is_cdn_ip(ip: str) -> bool:
    """تحقّق إن كان IP تابعًا لـ CDN (Cloudflare, Akamai, Fastly...)"""
    # نطاقات Cloudflare الشائعة
    cf_ranges = [
        "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
        "104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
        "172.64.", "172.65.", "172.66.", "172.67.",
        "173.245.", "103.21.", "103.22.", "103.31.",
        "141.101.", "108.162.", "190.93.", "188.114.",
        "197.234.", "198.41.",
    ]
    return any(ip.startswith(prefix) for prefix in cf_ranges)


# ── التقنيّات السبع ──────────────────────────────────────────

def _technique_mx(domain: str) -> list[dict]:
    """تقنيّة 1: استخراج IP من سجلّات MX (خادم البريد)"""
    results = []
    mx_records = _dig("MX", domain)
    for mx in mx_records:
        # MX format: "10 mail.example.com."
        parts = mx.split()
        if len(parts) >= 2:
            mx_host = parts[-1].rstrip(".")
            ip = _resolve(mx_host)
            if ip and not _is_cdn_ip(ip):
                results.append({
                    "ip": ip,
                    "source": "MX Record",
                    "detail": f"{mx_host} → {ip}",
                    "confidence": "high",
                })
    return results


def _technique_spf(domain: str) -> list[dict]:
    """تقنيّة 2: استخراج IP من سجلّ SPF/TXT"""
    results = []
    txt_records = _dig("TXT", domain)
    for txt in txt_records:
        # البحث عن ip4: في SPF
        ips = re.findall(r'ip4:(\d+\.\d+\.\d+\.\d+)', txt)
        for ip in ips:
            if not _is_cdn_ip(ip):
                results.append({
                    "ip": ip,
                    "source": "SPF Record",
                    "detail": f"ip4:{ip} in TXT record",
                    "confidence": "high",
                })
    return results


def _technique_subdomains(domain: str, subdomains: list[str] = None) -> list[dict]:
    """تقنيّة 3: فحص الفروع التي ليست خلف CDN"""
    results = []
    # فروع شائعة غالبًا بلا CDN
    common_subs = [
        f"mail.{domain}", f"ftp.{domain}", f"cpanel.{domain}",
        f"webmail.{domain}", f"smtp.{domain}", f"pop.{domain}",
        f"imap.{domain}", f"direct.{domain}", f"origin.{domain}",
        f"dev.{domain}", f"staging.{domain}", f"ns1.{domain}",
        f"ns2.{domain}", f"mx.{domain}", f"email.{domain}",
        f"old.{domain}", f"backup.{domain}", f"admin.{domain}",
        f"panel.{domain}", f"server.{domain}", f"host.{domain}",
    ]
    # إضافة الفروع المكتشفة سابقًا
    if subdomains:
        common_subs.extend(subdomains)
    common_subs = list(set(common_subs))

    seen_ips = set()
    for sub in common_subs:
        ip = _resolve(sub)
        if ip and not _is_cdn_ip(ip) and ip not in seen_ips:
            seen_ips.add(ip)
            results.append({
                "ip": ip,
                "source": "Subdomain (no CDN)",
                "detail": f"{sub} → {ip}",
                "confidence": "medium",
            })
    return results


def _technique_dns_history(domain: str) -> list[dict]:
    """تقنيّة 4: البحث في تاريخ DNS عبر APIs مجّانيّة"""
    results = []
    # SecurityTrails / ViewDNS (تحتاج API key — نستخدم بديل مجّاني)
    try:
        code, _, body = _fetch(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=15,
        )
        if code == 200 and body:
            for line in body.splitlines():
                parts = line.split(",")
                if len(parts) >= 2:
                    ip = parts[1].strip()
                    if ip and not _is_cdn_ip(ip) and re.match(r'\d+\.\d+\.\d+\.\d+', ip):
                        results.append({
                            "ip": ip,
                            "source": "DNS History (HackerTarget)",
                            "detail": f"{parts[0].strip()} → {ip}",
                            "confidence": "medium",
                        })
    except Exception:
        pass
    return results


def _technique_ssl_cert(ip: str, domain: str) -> bool:
    """تقنيّة 5: تحقّق أنّ شهادة SSL على IP تطابق النطاق"""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    # تحقّق من SAN أو CN
                    san = cert.get("subjectAltName", ())
                    for typ, val in san:
                        if domain in val:
                            return True
                    # CN fallback
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    cn = subject.get("commonName", "")
                    if domain in cn:
                        return True
    except Exception:
        pass
    return False


def _technique_headers(ip: str, domain: str) -> list[dict]:
    """تقنيّة 6: فحص headers الردّ عبر Origin IP لتسريب معلومات"""
    results = []
    try:
        code, hdrs, body = _fetch(
            f"http://{ip}/",
            headers={"Host": domain},
            timeout=10,
        )
        # headers مثيرة قد تسرّب معلومات
        interesting = ["X-Powered-By", "Server", "X-Backend-Server",
                       "X-Real-IP", "X-Forwarded-For", "Via",
                       "X-Server", "X-Host", "X-Origin-Server"]
        for h in interesting:
            val = hdrs.get(h, "")
            if val:
                results.append({
                    "header": h,
                    "value": val.strip(),
                })
    except Exception:
        pass
    return results


def _technique_reverse_ip(ip: str) -> list[str]:
    """تقنيّة 7: البحث عن مواقع أخرى على نفس IP"""
    try:
        code, _, body = _fetch(
            f"https://api.hackertarget.com/reverseiplookup/?q={ip}",
            timeout=15,
        )
        if code == 200 and body and "error" not in body.lower():
            domains = [line.strip() for line in body.splitlines()
                       if line.strip() and not line.startswith("server-")]
            return domains
    except Exception:
        pass
    return []


# ── التحقّق من Bypass ────────────────────────────────────────

def _verify_bypass(ip: str, domain: str) -> dict:
    """تحقّق أنّ Origin IP يخدم الموقع فعلًا (bypass حقيقي)"""
    result = {"ip": ip, "domain": domain, "http": False, "https": False,
              "http_size": 0, "https_size": 0, "ssl_match": False}
    # HTTP
    try:
        code, hdrs, body = _fetch(
            f"http://{ip}/",
            headers={"Host": domain},
            timeout=10,
        )
        if code == 200 and len(body) > 100:
            result["http"] = True
            result["http_size"] = len(body)
    except Exception:
        pass
    # HTTPS
    try:
        code, hdrs, body = _fetch(
            f"https://{ip}/",
            headers={"Host": domain},
            timeout=10,
        )
        if code == 200 and len(body) > 100:
            result["https"] = True
            result["https_size"] = len(body)
    except Exception:
        pass
    # SSL cert match
    result["ssl_match"] = _technique_ssl_cert(ip, domain)
    return result


# ── النقطة الرئيسيّة ─────────────────────────────────────────

def run(domain: str, subdomains: list[str], output_dir: str, config: dict) -> dict:
    """
    كشف Origin IP خلف CDN/Cloudflare عبر 7 تقنيّات
    ثمّ التحقّق من أنّه يخدم الموقع فعلًا
    """
    print(f"[*] Hunting origin IP for {domain}")

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    all_candidates = []

    # ── تقنيّة 1: MX ──
    print(f"\n  [1/7] MX Records")
    mx_results = _technique_mx(domain)
    for r in mx_results:
        print(f"    ✅ {r['ip']:20s} ← {r['detail']}")
    all_candidates.extend(mx_results)

    # ── تقنيّة 2: SPF ──
    print(f"  [2/7] SPF/TXT Records")
    spf_results = _technique_spf(domain)
    for r in spf_results:
        print(f"    ✅ {r['ip']:20s} ← {r['detail']}")
    all_candidates.extend(spf_results)

    # ── تقنيّة 3: Subdomains بلا CDN ──
    print(f"  [3/7] Subdomains (no CDN)")
    sub_results = _technique_subdomains(domain, subdomains)
    for r in sub_results:
        print(f"    ✅ {r['ip']:20s} ← {r['detail']}")
    all_candidates.extend(sub_results)

    # ── تقنيّة 4: DNS History ──
    print(f"  [4/7] DNS History")
    hist_results = _technique_dns_history(domain)
    for r in hist_results:
        print(f"    ✅ {r['ip']:20s} ← {r['detail']}")
    all_candidates.extend(hist_results)
    time.sleep(1)  # تأخير بين APIs

    # ── تجميع IPs الفريدة ──
    unique_ips = {}
    for c in all_candidates:
        ip = c["ip"]
        if ip not in unique_ips:
            unique_ips[ip] = {"sources": [], "confidence": c["confidence"]}
        unique_ips[ip]["sources"].append(f"{c['source']}: {c['detail']}")
        # رفع الثقة إن ظهر من مصادر متعدّدة
        if len(unique_ips[ip]["sources"]) >= 2:
            unique_ips[ip]["confidence"] = "high"
        if len(unique_ips[ip]["sources"]) >= 3:
            unique_ips[ip]["confidence"] = "confirmed"

    if not unique_ips:
        print(f"\n  [!] No origin IP candidates found")
        return {"candidates": [], "verified": None}

    # ── تقنيّة 5+6: التحقّق من كلّ IP مرشّح ──
    print(f"\n  [5-6/7] Verifying {len(unique_ips)} candidate(s)")
    verified = []
    for ip, info in unique_ips.items():
        v = _verify_bypass(ip, domain)
        v["sources"] = info["sources"]
        v["confidence"] = info["confidence"]

        # headers على Origin
        hdrs = _technique_headers(ip, domain)
        v["headers"] = hdrs

        status = ""
        if v["http"] or v["https"]:
            status = "🔥 BYPASS CONFIRMED"
            verified.append(v)
        elif v["ssl_match"]:
            status = "🟡 SSL matches but no HTTP response"
        else:
            status = "❌ not serving the site"

        proto = []
        if v["http"]:
            proto.append(f"HTTP ({v['http_size']}b)")
        if v["https"]:
            proto.append(f"HTTPS ({v['https_size']}b)")

        print(f"    {ip:20s} {status}")
        if proto:
            print(f"    {'':20s} Protocols: {', '.join(proto)}")
        if hdrs:
            for h in hdrs:
                print(f"    {'':20s} {h['header']}: {h['value']}")
        print(f"    {'':20s} Sources: {', '.join(info['sources'][:3])}")
        if info["confidence"] == "confirmed":
            print(f"    {'':20s} Confidence: ✅ CONFIRMED (3+ sources)")
        time.sleep(0.5)

    # ── تقنيّة 7: Reverse IP ──
    print(f"\n  [7/7] Reverse IP lookup")
    all_cohosted = []
    for v in verified:
        cohosted = _technique_reverse_ip(v["ip"])
        v["cohosted"] = cohosted
        all_cohosted.extend(cohosted)
        if cohosted:
            print(f"    {v['ip']}: {len(cohosted)} other site(s)")
            for d in cohosted[:10]:
                print(f"      • {d}")
        else:
            print(f"    {v['ip']}: VPS (no other sites)")

    # ── حفظ النتائج ──
    result = {
        "domain": domain,
        "candidates": [
            {"ip": ip, "sources": info["sources"], "confidence": info["confidence"]}
            for ip, info in unique_ips.items()
        ],
        "verified": verified,
        "cohosted": list(set(all_cohosted)),
    }

    # حفظ JSON
    with open(out_dir / "origin_ip.json", "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    # حفظ ملخّص نصّي
    with open(out_dir / "origin_ip.txt", "w") as f:
        f.write(f"Origin IP Discovery — {domain}\n")
        f.write("=" * 50 + "\n\n")
        for v in verified:
            f.write(f"🔥 VERIFIED: {v['ip']}\n")
            f.write(f"   HTTP:  {'YES' if v['http'] else 'NO'} ({v.get('http_size', 0)}b)\n")
            f.write(f"   HTTPS: {'YES' if v['https'] else 'NO'} ({v.get('https_size', 0)}b)\n")
            f.write(f"   SSL:   {'matches' if v['ssl_match'] else 'no match'}\n")
            f.write(f"   Sources: {', '.join(v['sources'])}\n")
            if v.get("cohosted"):
                f.write(f"   Co-hosted: {', '.join(v['cohosted'][:10])}\n")
            f.write("\n")

    # ── ملخّص ──
    print(f"\n{'=' * 56}")
    print(f"  Origin IP Discovery Complete — {domain}")
    print(f"{'=' * 56}")
    print(f"  Candidates tested : {len(unique_ips)}")
    print(f"  Verified bypasses : {len(verified)}")
    if verified:
        for v in verified:
            print(f"  🔥 {v['ip']} (HTTP: {'✅' if v['http'] else '❌'} | HTTPS: {'✅' if v['https'] else '❌'})")
    print(f"  Co-hosted sites   : {len(all_cohosted)}")
    print(f"  Results saved     : {out_dir}/origin_ip.json")

    return result
