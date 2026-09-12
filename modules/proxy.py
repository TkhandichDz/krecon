"""
krecon :: proxy
وحدة البروكسي الدوّار — تدعم Tor + HTTP proxy + قائمة بروكسيّات
تُدمج مع كلّ الموديولات التي تُرسل طلبات HTTP
"""
from __future__ import annotations

import os
import socket
import subprocess
import urllib.request
import ssl
import time


# ── عدّاد الطلبات لتدوير Tor ─────────────────────────
_request_count = 0
_rotate_every = 20


def init(config: dict) -> dict:
    """تهيئة البروكسي من الإعدادات. يُرجع config مُحدَّث مع opener."""
    global _rotate_every

    tor_cfg = config.get("tor", {})
    proxy_url = config.get("proxy")

    # Tor مفعّل؟
    if tor_cfg.get("enabled"):
        socks_url = tor_cfg.get("socks", "socks5://127.0.0.1:9050")
        _rotate_every = tor_cfg.get("rotate_every", 20)

        # تحقّق أنّ Tor يعمل
        if _check_tor():
            config["_proxy_url"] = socks_url
            config["_proxy_type"] = "tor"
            print(f"[*] proxy       : Tor ({socks_url}) — rotate every {_rotate_every} requests")
        else:
            print("[!] Tor not running (127.0.0.1:9050 refused). Install: sudo apt install tor && sudo systemctl start tor")
            config["_proxy_type"] = None

    # بروكسي عادي (Burp أو proxy مدفوع)
    elif proxy_url:
        config["_proxy_url"] = proxy_url
        config["_proxy_type"] = "http"
        print(f"[*] proxy       : {proxy_url}")

    else:
        config["_proxy_type"] = None

    return config


def _check_tor() -> bool:
    """تحقّق أنّ Tor SOCKS يعمل على المنفذ 9050"""
    try:
        s = socket.create_connection(("127.0.0.1", 9050), timeout=3)
        s.close()
        return True
    except (ConnectionRefusedError, OSError):
        return False


def rotate_tor_circuit():
    """إرسال إشارة NEWNYM لـ Tor لتغيير الدائرة (= IP جديد)"""
    try:
        # عبر Control Port (يحتاج إعداد في /etc/tor/torrc)
        s = socket.create_connection(("127.0.0.1", 9051), timeout=3)
        s.send(b'AUTHENTICATE ""\r\n')
        resp = s.recv(256)
        if b"250" in resp:
            s.send(b"SIGNAL NEWNYM\r\n")
            resp = s.recv(256)
            s.close()
            if b"250" in resp:
                print("[*] Tor: new circuit (new IP)")
                time.sleep(1)  # انتظر حتّى تُبنى الدائرة الجديدة
                return True
        s.close()
    except Exception:
        pass

    # بديل: إعادة تحميل Tor (يحتاج sudo)
    try:
        subprocess.run(["sudo", "systemctl", "reload", "tor"],
                       capture_output=True, timeout=5)
        time.sleep(2)
        return True
    except Exception:
        return False


def get_opener(config: dict) -> urllib.request.OpenerDirector:
    """بناء opener مع البروكسي المُعدّ (أو بدونه)"""
    global _request_count

    proxy_type = config.get("_proxy_type")
    proxy_url = config.get("_proxy_url", "")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    handlers = [urllib.request.HTTPSHandler(context=ctx)]

    if proxy_type == "tor":
        # تدوير الدائرة كلّ N طلب
        _request_count += 1
        if _request_count % _rotate_every == 0:
            rotate_tor_circuit()

        # استخدام PySocks لدعم SOCKS5
        try:
            import socks
            from sockshandler import SocksiPyHandler
            handlers.append(SocksiPyHandler(socks.SOCKS5, "127.0.0.1", 9050))
        except ImportError:
            # PySocks غير مثبّت — نستخدم متغيّرات البيئة كبديل
            os.environ["ALL_PROXY"] = "socks5h://127.0.0.1:9050"
            os.environ["all_proxy"] = "socks5h://127.0.0.1:9050"

    elif proxy_type == "http":
        proxy_handler = urllib.request.ProxyHandler({
            "http": proxy_url,
            "https": proxy_url,
        })
        handlers.append(proxy_handler)

    return urllib.request.build_opener(*handlers)


def get_tool_proxy_args(config: dict, tool: str) -> list[str]:
    """إرجاع أعلام البروكسي لأداة CLI معيّنة"""
    proxy_type = config.get("_proxy_type")
    proxy_url = config.get("_proxy_url", "")

    if not proxy_type:
        return []

    # بعض الأدوات بطيئة جدًّا عبر Tor — تتخطّاه تلقائيًّا
    skip_list = config.get("tor", {}).get("skip_tor", [])
    if proxy_type == "tor" and tool in skip_list:
        return []

    # كلّ أداة لها علم مختلف
    proxy_args = {
        "httpx": ["-http-proxy", proxy_url],
        "katana": ["-proxy", proxy_url],
        "nuclei": ["-proxy", proxy_url],
        "ffuf": ["-x", proxy_url],
        "gobuster": ["--proxy", proxy_url],
        "subfinder": [],  # subfinder لا يدعم proxy مباشرةً
        "gau": [],        # gau لا يدعم proxy
        "waybackurls": [],  # passive — لا يحتاج proxy
    }

    return proxy_args.get(tool, [])


def get_ip(config: dict) -> str:
    """جلب IP الحالي (للتحقّق من أنّ البروكسي يعمل)"""
    try:
        opener = get_opener(config)
        req = urllib.request.Request("https://api.ipify.org?format=text",
                                     headers={"User-Agent": "curl/8.0"})
        r = opener.open(req, timeout=10)
        return r.read().decode().strip()
    except Exception as e:
        return f"error: {e}"
