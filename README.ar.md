# krecon — أداة Recon لصيد الباونتي

```
    ██╗  ██╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
    ██║ ██╔╝██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
    █████╔╝ ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
    ██╔═██╗ ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
    ██║  ██╗██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
                    v1.1.0 — @kadi
```

أداة recon احترافيّة مبنيّة بـ Python، مصمّمة لصيّادي الباونتي. تجمع المعلومات تلقائيًّا من مصادر passive وactive، تُحلّل JavaScript، تكشف التقنيّات، تُصنّف الروابط حسب نوع الثغرة، وتُولّد تقريرًا HTML جميلًا — كلّ ذلك بأمر واحد.

## الفلسفة

```
Passive أوّلًا (لا يلمس الهدف = لا حظر)
    ↓
Active مُقيّد (معدّل منخفض + تأخير)
    ↓
تحليل ذكي (JS + تقنيّات + تصنيف)
    ↓
تقرير HTML جاهز
```

---

## التثبيت

```bash
# لا حاجة لتثبيت — شغّله مباشرةً
cd tools/krecon
python3 krecon.py --help

# الاعتماد الوحيد المطلوب:
pip3 install --user PySocks   # لدعم Tor
pip3 install --user pyyaml    # لقراءة config.yaml (اختياري)
```

### الأدوات الخارجيّة المطلوبة

الأداة تعمل بدونها (تستخدم بدائل Python) لكنّها أسرع وأشمل معها:

| الأداة | الوظيفة | التثبيت |
|--------|---------|---------|
| `subfinder` | تعداد النطاقات الفرعيّة | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx` | فحص المضيفات الحيّة + بصمة التقنيّة | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `gau` | جمع روابط من الأرشيفات | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| `waybackurls` | جمع روابط من Wayback Machine | `go install github.com/tomnomnom/waybackurls@latest` |
| `katana` | زحف حيّ على المواقع | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `gf` | تصنيف الروابط حسب أنماط الثغرات | `go install github.com/tomnomnom/gf@latest` |

---

## الاستخدام

### تشغيل كامل (كلّ الموديولات)
```bash
python3 krecon.py target.com
```

### مع Tor (تجنّب الحظر — يُدوّر IP تلقائيًّا)
```bash
python3 krecon.py target.com --tor
```

### passive فقط (لا يُرسل أيّ طلب للهدف)
```bash
python3 krecon.py target.com --passive-only
```

### مع ملفّ scope صريح (يتخطّى تعداد النطاقات)
```bash
python3 krecon.py target.com -s scope.txt
```

### عبر Burp proxy
```bash
python3 krecon.py target.com -x http://127.0.0.1:8080
```

### موديولات محدّدة فقط
```bash
python3 krecon.py target.com -m subs,live,js
```

### وضع عدواني (معدّل أعلى — فقط بإذن صريح)
```bash
python3 krecon.py target.com --aggressive
```

### فحص IP الحالي
```bash
python3 krecon.py target.com --check-ip        # IP العادي
python3 krecon.py target.com --check-ip --tor   # IP عبر Tor
```

---

## الأعلام (Options)

| العلم | الاختصار | الوصف |
|-------|----------|-------|
| `--modules` | `-m` | موديولات محدّدة (مفصولة بفاصلة): `subs,live,urls,js,classify,tech,report` |
| `--scope` | `-s` | ملفّ scope صريح (سطر لكلّ مضيف) |
| `--proxy` | `-x` | بروكسي HTTP (مثل Burp) |
| `--handle` | `-u` | اسم الباحث (يظهر في User-Agent وX-Bug-Bounty) |
| `--tor` | `-T` | توجيه الطلبات عبر Tor (IP دوّار) |
| `--passive-only` | `-p` | passive فقط — لا يلمس الهدف |
| `--aggressive` | `-a` | معدّل عالٍ (rate=30, conc=10) — بإذن فقط |
| `--check-ip` | — | عرض IP الحالي والخروج |
| `--config` | `-c` | ملفّ إعدادات YAML مخصّص |
| `--version` | `-V` | عرض الإصدار |

---

## الموديولات (٨ موديولات)

### 1. `subs` — تعداد النطاقات الفرعيّة
```
كيف يعمل:
  subfinder -d target.com  →  قائمة فروع
  بديل: crt.sh API (إن لم يكن subfinder مثبّتًا)
  يُضيف النطاق الجذر تلقائيًّا
  يُزيل التكرار ويُرتّب

المخرجات:
  subdomains.txt  →  سطر لكلّ نطاق فرعي
```

### 2. `live` — فحص المضيفات الحيّة
```
كيف يعمل:
  httpx مع -sc -title -tech-detect  →  أيّ فرع حيّ + تقنيّته
  بديل: urllib HEAD requests (إن لم يكن httpx مثبّتًا)
  يكشف ردود 403/429 (حظر محتمل) ويُنبّه

المخرجات:
  live.txt       →  بيانات httpx كاملة (status + title + tech)
  live_urls.txt  →  URLs فقط
```

### 3. `urls` — اكتشاف الروابط
```
كيف يعمل:
  المرحلة 1 — Passive (آمن، لا يلمس الهدف):
    gau          →  أرشيفات (AlienVault, Wayback, CommonCrawl)
    waybackurls  →  Wayback Machine مباشرةً
  المرحلة 2 — Active (مُقيّد بالمعدّل):
    katana       →  زحف حيّ بعمق 2 + تتبّع JS

المخرجات:
  urls.txt    →  كلّ الروابط المكتشفة (unique)
  params.txt  →  الروابط التي فيها معلمات (= نقاط حقن)
```

### 4. `js` — تحليل JavaScript
```
كيف يعمل:
  يُصفّي ملفّات .js من قائمة الروابط
  يجلب حتّى 20 ملفّ JS + 10 chunks إضافيّة
  يبحث في الكود عن:
    • مسارات API (/api/, /v1/, /oauth, /graphql...)
    • أسرار (api_key, secret, password, token, AWS keys...)
    • روابط داخليّة (dev, staging, localhost, internal...)
    • أنماط IDOR (user_id, order_id, account_id...)
    • أدوار/صلاحيّات (is_admin, role, permission...)
    • GraphQL (query, mutation, __schema...)
    • WebSocket (wss://...)

المخرجات:
  js_analysis/
    api_endpoints.txt     →  مسارات API مستخرجة
    secrets.txt           →  أسرار محتملة
    internal_urls.txt     →  روابط dev/staging/internal
    all_urls.txt          →  كلّ URLs في JS
    findings_summary.txt  →  ملخّص النتائج
```

### 5. `classify` — تصنيف الروابط حسب الثغرة
```
كيف يعمل:
  يُمرّر الروابط عبر gf patterns (أو regex بديل):
    idor    →  id=, user_id=, order_id=, ref=...
    ssrf    →  url=, redirect=, dest=, proxy=, fetch=...
    sqli    →  id=, query=, search=, order=, sort=...
    xss     →  q=, search=, msg=, error=, name=...
    ssti    →  template=, name=, page=...
    redirect →  url=, next=, return=, goto=, forward=...
    lfi     →  file=, page=, path=, include=, dir=...

المخرجات:
  gf/
    idor.txt    →  روابط محتملة لـ IDOR
    ssrf.txt    →  روابط محتملة لـ SSRF
    xss.txt     →  ...
    (ملفّ لكلّ نمط فيه نتائج)
```

### 6. `tech` — كشف التقنيّات والفحوصات الموجّهة
```
كيف يعمل:
  لكلّ مضيف حيّ، يفحص:

  WordPress:
    يبحث عن /wp-content/, wp-json في HTML
    يفحص /wp-json/wp/v2/users (user enum)
    يفحص /wp-json/wp/v2/pages (pages listing)

  GraphQL:
    يجرّب /graphql, /api/graphql, /api/bff, /query
    يُرسل introspection query
    يجرّب field suggestion إن كان introspection مُعطّلًا

  API Documentation:
    يفحص /swagger.json, /openapi.json, /api-docs, /swagger-ui/, /redoc

  Info Disclosure:
    يفحص /.git/HEAD, /.env, /server-status, /debug, /actuator/health
    ⭐ يتحقّق من المحتوى (يكشف false positives — redirect/catch-all)

المخرجات:
  tech_probes.json   →  نتائج JSON مفصّلة
  tech_summary.txt   →  ملخّص مقروء
```

### 7. `proxy` — البروكسي الدوّار
```
كيف يعمل:
  Tor (SOCKS5):
    يتّصل بـ 127.0.0.1:9050
    يُدوّر الدائرة (= IP جديد) كلّ N طلب
    يدعم PySocks لاتّصال SOCKS5 حقيقي
  HTTP Proxy:
    يدعم Burp (http://127.0.0.1:8080)
    يدعم بروكسي مدفوع (http://user:pass@proxy:port)
  يُمرّر أعلام البروكسي لأدوات CLI (httpx, katana, nuclei, ffuf, gobuster)

الإعداد:
  config.yaml → tor.enabled: true
  أو علم سطر الأوامر: --tor
```

### 8. `report` — تقرير HTML
```
كيف يعمل:
  يُولّد تقريرًا HTML مستقلًّا (بلا اعتماديّات خارجيّة)
  Dark theme (#1a1a2e)
  أقسام قابلة للطيّ (details/summary)

  الأقسام:
    • ملخّص بطاقات (subdomains, live, urls, params, JS, secrets)
    • اكتشافات عالية الأولويّة (أسرار, روابط داخليّة, تقنيّات مكشوفة)
    • جدول النطاقات الفرعيّة (حيّ/ميّت + التقنيّة)
    • كشف التقنيّات
    • تصنيف الثغرات (IDOR, SSRF, XSS...)
    • تحليل JS
    • Footer مع اسم الباحث والتاريخ

المخرجات:
  report.html  →  افتحه في المتصفّح
```

---

## مثال تشغيل كامل

```bash
$ python3 krecon.py example.com --tor

    ██╗  ██╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
    ...
    v1.1.0 — @kadi

[*] target      : example.com
[*] output      : recon/example.com/
[*] handle      : kadi
[*] rate        : 5 req/s | conc 3 | delay 300ms
[*] proxy       : Tor (socks5://127.0.0.1:9050) — rotate every 20 requests
[*] modules     : subs, live, urls, js, classify, tech, report

[1] Subdomain Enumeration      →  23 subdomains
[2] Live Host Discovery        →  12 live hosts
[3] URL Discovery              →  11,211 URLs (3,225 with params)
[4] JavaScript Analysis        →  10 files, 0 secrets
[5] URL Classification         →  74 IDOR, 534 SSRF, 71 SQLi
[6] Technology Detection       →  5 techs, 18 probes
[7] Report Generation          →  report.html

krecon complete — example.com (22m)
```

---

## بنية المشروع

```
krecon/
├── krecon.py              ← نقطة الدخول (CLI)
├── config.yaml            ← إعدادات (معدّل، بروكسي، handle...)
├── modules/
│   ├── subdomains.py      ← تعداد الفروع
│   ├── livehosts.py       ← فحص الحيّ + بصمة التقنيّة
│   ├── urls.py            ← جمع الروابط (passive + active)
│   ├── jsanalyzer.py      ← تحليل JS (endpoints + secrets)
│   ├── classifier.py      ← تصنيف حسب نوع الثغرة
│   ├── techdetect.py      ← كشف WordPress/GraphQL/API/.git/.env
│   ├── proxy.py           ← بروكسي دوّار (Tor/HTTP)
│   └── reporter.py        ← تقرير HTML (dark theme)
└── README.md
```

---

## الإعدادات (config.yaml)

```yaml
handle: "kadi"              # اسمك
rate_limit: 5               # طلبات/ثانية
concurrency: 3              # تزامن
delay_ms: 300               # تأخير بين الطلبات

# Tor (تدوير IP تلقائي)
tor:
  enabled: false            # true لتفعيل
  socks: "socks5://127.0.0.1:9050"
  rotate_every: 20          # IP جديد كلّ 20 طلب

# أو بروكسي عادي
# proxy: "http://127.0.0.1:8080"
```

---

## كشف False Positives

الأداة تتحقّق من **محتوى** الردّ، لا status code فقط:

```
/.git/HEAD  →  يجب أن يحوي "ref: refs/" (ليس HTML)
/.env       →  يجب أن يحوي KEY=VALUE (ليس HTML)
/swagger    →  يجب أن يكون JSON (ليس HTML)
/robots.txt →  يجب ألّا يكون HTML

إذا كان الردّ صفحة HTML عاديّة (catch-all/redirect) = يُتجاهل تلقائيًّا
```

---

## ⚠️ تحذير قانوني

شغّل هذه الأداة **فقط** على أهداف تملك إذنًا صريحًا باختبارها (برامج Bug Bounty، اختبار اختراق مُصرَّح، أو أنظمتك الخاصّة). المسح غير المُصرَّح قد يكون جريمة.

---

**صنعها:** Kadi Kadanov — [@kadi](https://github.com/Kadanov)
