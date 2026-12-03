import asyncio, csv, hashlib, hmac, io, ipaddress, json, os, random, re, secrets, sqlite3, statistics, threading, time
from collections import Counter
import httpx
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

BASE = os.path.dirname(os.path.abspath(__file__)); ST = os.path.join(BASE, "static")
DB_PATH = os.environ.get("CIPHERTRAP_DB", os.path.join(BASE, "..", "ciphertrap.db"))
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
SOC_USER, SOC_PASS = "defender", "SecureSOC@2026"
SECRET = secrets.token_hex(16); SOC_TOKENS = set()
app = FastAPI(title="NexusCore", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/assets", StaticFiles(directory=ST), name="assets")

# ---------- database ----------
db = sqlite3.connect(DB_PATH, check_same_thread=False); db.row_factory = sqlite3.Row; lock = threading.Lock()
db.executescript("""
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, ip TEXT, ua TEXT, os TEXT, browser TEXT, country TEXT, city TEXT,
 isp TEXT, lat REAL, lon REAL, headers TEXT, first_seen REAL, last_seen REAL, ks TEXT DEFAULT '[]', fp TEXT DEFAULT '{}',
 classification TEXT DEFAULT 'Targeted Human Intruder', bot_prob INTEGER DEFAULT 0, score INTEGER DEFAULT 0, reasons TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, sid TEXT, ts REAL, type TEXT, category TEXT, endpoint TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ev_sid ON events(sid);
""")
def run(sql, a=()):
    with lock:
        cur = db.execute(sql, a); db.commit()
        return [dict(r) for r in cur.fetchall()] if cur.description else []

# ---------- helpers ----------
def client_ip(req):
    cand = req.headers.get("x-forwarded-for", "").split(",")[0].strip() if TRUST_PROXY else ""
    for c in (cand, req.client.host if req.client else ""):
        try: return str(ipaddress.ip_address(c))
        except ValueError: pass
    return "0.0.0.0"
BOT_UA = re.compile(r"curl|python|sqlmap|nikto|nmap|masscan|hydra|wget|go-http|zgrab|scanner|bot|crawler|httpclient|java/|libwww|burp|^$", re.I)
def parse_ua(u):
    u = u or ""; o = "Unknown"; b = "Unknown"
    for p, n in [(r"Windows NT 10", "Windows 10/11"), (r"Windows", "Windows"), (r"Android", "Android"), (r"iPhone|iPad", "iOS"), (r"Mac OS X", "macOS"), (r"Linux", "Linux")]:
        if re.search(p, u): o = n; break
    for p, n in [(r"curl/", "curl"), (r"python-requests|python-urllib|aiohttp|httpx", "Python HTTP client"), (r"sqlmap", "sqlmap"), (r"Nikto", "Nikto"),
                 (r"Go-http-client", "Go HTTP client"), (r"Edg/", "Edge"), (r"OPR/|Opera", "Opera"), (r"Firefox/", "Firefox"), (r"Chrome/", "Chrome"), (r"Safari/", "Safari")]:
        if re.search(p, u): b = n; break
    return o, b
SIM = [("Russia", "Moscow", "AS12389 Rostelecom", 55.75, 37.62), ("China", "Shenzhen", "AS4134 Chinanet", 22.54, 114.06),
       ("Brazil", "Sao Paulo", "AS28573 Claro", -23.55, -46.63), ("Netherlands", "Amsterdam", "AS14061 DigitalOcean", 52.37, 4.90),
       ("United States", "Ashburn", "AS16509 Amazon AWS", 39.04, -77.49), ("Iran", "Tehran", "AS58224 TCI", 35.69, 51.39),
       ("Vietnam", "Hanoi", "AS45899 VNPT", 21.03, 105.85), ("Germany", "Frankfurt", "AS24940 Hetzner", 50.11, 8.68)]
GEO = {}
async def geo(ip):
    if ip in GEO: return GEO[ip]
    a = ipaddress.ip_address(ip); res = None
    if not (a.is_private or a.is_loopback or a.is_reserved):
        try:
            async with httpx.AsyncClient(timeout=2.5) as c:
                j = (await c.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,lat,lon")).json()
            if j.get("status") == "success": res = (j["country"], j["city"], j["isp"], j["lat"], j["lon"])
        except Exception: pass
    if not res:
        s = SIM[int(hashlib.sha1(ip.encode()).hexdigest(), 16) % len(SIM)]; res = (s[0], s[1], s[2] + " (simulated)", s[3], s[4])
    GEO[ip] = res; return res

class Hub:
    def __init__(s): s.c = set()
    async def broadcast(s, m):
        for w in list(s.c):
            try: await w.send_json(m)
            except Exception: s.c.discard(w)
hub = Hub()

# ---------- AI behavioural engine ----------
def rescore(sid):
    r = run("select * from sessions where id=?", (sid,))
    if not r: return
    s = r[0]; ev = run("select ts,category,endpoint,detail from events where sid=? order by ts", (sid,))
    ks = json.loads(s["ks"] or "[]"); fp = json.loads(s["fp"] or "{}"); ts = [e["ts"] for e in ev]; n = len(ev)
    iv = [b - a for a, b in zip(ts, ts[1:])]; bot = 0; why = []
    if BOT_UA.search(s["ua"] or ""): bot += 50; why.append("Automation signature in User-Agent")
    if not fp and n >= 3: bot += 25; why.append("No JavaScript telemetry (headless client)")
    if n >= 4 and iv and statistics.median(iv) < 0.8: bot += 30; why.append("Sub-second request cadence")
    if n >= 5 and iv:
        m = statistics.mean(iv)
        if m > 0 and statistics.pstdev(iv) / m < 0.15: bot += 15; why.append("Machine-regular request intervals")
    if len(ks) >= 5:
        m = statistics.mean(ks); sd = statistics.pstdev(ks)
        if m < 35: bot += 25; why.append(f"Inhuman keystroke speed ({m:.0f} ms avg)")
        elif sd < 5: bot += 15; why.append("Uniform keystroke timing")
        else: bot -= 20; why.append(f"Human-like keystroke rhythm ({m:.0f} ms avg, sd {sd:.0f})")
    if n and len({e["endpoint"] for e in ev}) >= 6 and ts[-1] - ts[0] < 15: bot += 15; why.append("Rapid multi-endpoint sweep")
    if fp: bot -= 10
    if fp and any(e["category"] == "Command Execution" for e in ev): bot -= 10; why.append("Interactive terminal use with live browser")
    bot = max(0, min(100, bot)); label = "Automated Bot / Scanner" if bot >= 50 else "Targeted Human Intruder"
    c = Counter(e["category"] for e in ev); sens = sum(1 for e in ev if e["category"] == "Command Execution" and e["detail"].startswith("[SENSITIVE]"))
    sc = 0
    if c["SQL Injection"]: sc += 25 + min(10, 5 * (c["SQL Injection"] - 1))
    if c["Brute Force"]: sc += 15 + min(15, 3 * c["Brute Force"])
    if c["Command Execution"]: sc += 20 + min(20, 2 * c["Command Execution"]) + min(16, 8 * sens)
    if c["Recon"]: sc += 5 + min(10, c["Recon"])
    if c["API Scraping"]: sc += 15 + min(10, 2 * c["API Scraping"])
    if c["Data Exfiltration"]: sc += 20
    if label.startswith("Targeted") and sc > 20: sc += 8
    run("update sessions set classification=?,bot_prob=?,score=?,reasons=?,last_seen=? where id=?", (label, bot, min(100, sc), json.dumps(why), time.time(), sid))

async def track(req, etype, cat, endpoint=None, detail=""):
    sid = req.state.sid; ip = client_ip(req); ua = req.headers.get("user-agent", ""); now = time.time()
    if not run("select 1 from sessions where id=?", (sid,)):
        g = await geo(ip); o, b = parse_ua(ua)
        hd = {k: v for k, v in req.headers.items() if k.lower() != "cookie"}
        run("insert or ignore into sessions(id,ip,ua,os,browser,country,city,isp,lat,lon,headers,first_seen,last_seen) values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, ip, ua, o, b, g[0], g[1], g[2], g[3], g[4], json.dumps(hd), now, now))
    endpoint = endpoint or req.url.path
    run("insert into events(sid,ts,type,category,endpoint,detail) values(?,?,?,?,?,?)", (sid, now, etype, cat, endpoint, detail[:2000]))
    rescore(sid); s = run("select ip,country,city,classification,score from sessions where id=?", (sid,))[0]
    await hub.broadcast({"sid": sid, "ts": now, "type": etype, "category": cat, "endpoint": endpoint, "detail": detail[:300], **s})

@app.middleware("http")
async def sess_mw(req: Request, call_next):
    sid = req.cookies.get("nx_sid", "")
    if not re.fullmatch(r"[a-f0-9]{16,64}", sid):
        sid = hashlib.sha256((client_ip(req) + "|" + req.headers.get("user-agent", "")).encode()).hexdigest()[:24]
    req.state.sid = sid; resp = await call_next(req)
    resp.set_cookie("nx_sid", sid, max_age=86400 * 30, httponly=True, samesite="lax"); return resp

def vault_ok(req): return hmac.compare_digest(req.cookies.get("nx_auth", ""), hashlib.sha256((req.state.sid + SECRET).encode()).hexdigest()[:24])
def soc_ok(c): return c.get("soc_token", "") in SOC_TOKENS

# ---------- fake data ----------
def users(n, seed=7):
    r = random.Random(seed); F = "James Mary Robert Priya Wei Olga Carlos Fatima Liam Aiko Noah Sara Ivan Chloe Omar".split(); L = "Smith Patel Chen Ivanov Garcia Khan Muller Tanaka Brown Silva Nguyen Rossi".split()
    D = ["Finance", "Engineering", "HR", "Sales", "IT Ops", "Legal"]; out = []
    for i in range(n):
        f, l = r.choice(F), r.choice(L)
        out.append({"id": 1000 + i, "name": f"{f} {l}", "email": f"{f}.{l}@nexuscore-corp.com".lower(), "department": r.choice(D),
                    "role": r.choice(["Manager", "Analyst", "Engineer", "Director", "Admin"]), "salary": r.randint(48, 210) * 1000,
                    "ssn": f"9{r.randint(10,99)}-{r.randint(10,99)}-{r.randint(1000,9999)}", "pwd_hash": hashlib.md5(str(r.random()).encode()).hexdigest(),
                    "api_token": "nx_" + secrets.token_hex(8) if False else "nx_" + hashlib.sha1(f"{seed}{i}".encode()).hexdigest()[:16]})
    return out
CONFIG = """# NexusCore production config
APP_ENV=production
DB_HOST=10.20.4.15
DB_USER=nexus_admin
DB_PASS=Nx!Pr0d#2024
AWS_ACCESS_KEY_ID=AKIAFAKE7Q2ZTEXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrFAKE/K7MDENG/bPxRfiCYEXAMPLEKEY
STRIPE_SECRET=sk_live_FAKE51Hc9dQ2eZvKYlo2C
JWT_SECRET=7f3a9c1e5b2d48a6"""
SHADOW = "root:$6$rounds=5000$Zk2fX9$Q1vN3u0pL8mH7sTqYfAeWc2nD4rK5jXbV6gHtUo9iPzMlS1aEwRyC3dFkJ8hGnBvQx0LzTmPaS4dEuYcWr6Hq/:19500:0:99999:7:::\nsvc_admin:$6$rounds=5000$Qa7pL1$Hs8dKf2Gm5RtYx3NvBc9ZaWq4eJuLoP6iT0yXhVnCsDfGk1MbRz7QwEaSdFgHjKlPoIuYtReWq2ZxCvBnMa:19500:0:99999:7:::"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsvc_admin:x:1001:1001:Service Admin:/home/svc_admin:/bin/bash\npostgres:x:114:120:PostgreSQL:/var/lib/postgresql:/bin/bash"
LSLA = "total 48\ndrwxr-xr-x 6 svc_admin svc_admin 4096 Nov 28 02:14 .\ndrwxr-xr-x 4 root      root      4096 Mar 11  2023 ..\n-rw------- 1 svc_admin svc_admin 7312 Nov 28 02:10 .bash_history\ndrwxr-xr-x 2 svc_admin svc_admin 4096 Oct 02 11:40 backups\n-rw-r--r-- 1 svc_admin svc_admin  412 Oct 02 11:41 config.env\n-rwxr-xr-x 1 svc_admin svc_admin 1288 Aug 19 09:02 deploy.sh\n-rw-r--r-- 1 svc_admin svc_admin 91264 Nov 01 17:55 employees.db\ndrwxr-xr-x 2 svc_admin svc_admin 4096 Nov 27 23:59 logs\n-rw-r--r-- 1 svc_admin svc_admin  203 Sep 14 15:21 notes.txt"
FILES = {"config.env": (CONFIG, True), "/etc/shadow": (SHADOW, True), "/etc/passwd": (PASSWD, True), "notes.txt": ("TODO: rotate DB creds before audit.\nVPN: vpn.nexuscore-corp.com  (svc_admin / Winter2024!)\nBackup NAS: 10.20.4.30", False),
         "deploy.sh": ("#!/bin/bash\ngit pull origin main && docker compose up -d --build\necho deployed", False), "employees.db": ("SQLite format 3\x00 [binary data]", True)}
def fake_exec(cmd):
    c = cmd.strip(); p = c.split()
    if not p: return "", False
    b = p[0]; args = p[1:]; flat = " ".join(args)
    if c in ("dump db", "dump database") or b == "dump":
        rows = users(6, 3); t = "id    name              email                              salary    pwd_hash\n" + "-" * 95 + "\n"
        return t + "\n".join(f"{u['id']}  {u['name']:<16}  {u['email']:<33}  {u['salary']:<8}  {u['pwd_hash']}" for u in rows) + "\n\n6 rows dumped from nexus_prod.employees", True
    if b in ("ls", "ll", "dir"): return (LSLA if b == "ll" or "-l" in flat else "backups  config.env  deploy.sh  employees.db  logs  notes.txt"), False
    if b == "whoami": return "svc_admin", False
    if b == "id": return "uid=1001(svc_admin) gid=1001(svc_admin) groups=1001(svc_admin),27(sudo),999(docker)", False
    if b == "pwd": return "/home/svc_admin", False
    if b == "hostname": return "nexus-prod-01", False
    if b == "uname": return ("Linux nexus-prod-01 5.4.0-150-generic #167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux" if "-a" in flat else "Linux"), False
    if b == "uptime": return " 02:31:07 up 143 days,  4:12,  2 users,  load average: 0.21, 0.34, 0.30", False
    if b == "date": return time.strftime("%a %b %d %H:%M:%S UTC %Y", time.gmtime()), False
    if b == "echo": return flat, False
    if b == "cd": return "", False
    if b in ("ifconfig", "ip"): return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.20.4.12  netmask 255.255.255.0  broadcast 10.20.4.255\n        ether 02:42:0a:14:04:0c  txqueuelen 1000", False
    if b == "ps": return "USER       PID %CPU %MEM COMMAND\nroot         1  0.0  0.1 /sbin/init\npostgres   812  0.3  2.1 /usr/lib/postgresql/12/bin/postgres\nwww-data  1190  0.1  1.4 nginx: worker process\nsvc_admin 2288  0.0  0.1 -bash", False
    if b in ("netstat", "ss"): return "Proto Local Address        State\ntcp   0.0.0.0:22         LISTEN\ntcp   0.0.0.0:443        LISTEN\ntcp   10.20.4.12:5432   LISTEN\ntcp   10.20.4.12:22      ESTABLISHED", True
    if b == "df": return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1       100G   61G   39G  61% /\n/dev/sdb1       500G  212G  288G  43% /data", False
    if b == "free": return "              total        used        free\nMem:          16044        9210        1873\nSwap:          2047         118        1929", False
    if b == "history": return "    1  cd /var/www\n    2  vim config.env\n    3  sudo systemctl restart nginx\n    4  ssh backup@10.20.4.30\n    5  history", True
    if b == "env": return "USER=svc_admin\nHOME=/home/svc_admin\nSHELL=/bin/bash\nPATH=/usr/local/bin:/usr/bin:/bin\nDB_PASS=Nx!Pr0d#2024", True
    if b == "sudo": return "[sudo] password for svc_admin: \nSorry, try again.\nsudo: 3 incorrect password attempts", True
    if b in ("wget", "curl", "nc", "ncat", "ssh", "scp", "ping"): return f"{b}: connect: Connection timed out", True
    if b in ("chmod", "chown", "rm", "mv", "cp", "mkdir", "touch", "kill", "python", "python3", "bash", "sh", "nano", "vim"): return (f"{b}: Permission denied" if b not in ("python", "python3", "bash", "sh") else ""), True
    if b == "help": return "Available: ls cat whoami id pwd uname uptime ps netstat ifconfig df free env history dump db hostname date exit clear", False
    if b in ("cat", "less", "more", "head", "tail"):
        if not args: return "", False
        f = args[-1]; k = f if f in FILES else os.path.basename(f) if os.path.basename(f) in FILES and not f.startswith("/etc") else f
        if k in FILES: return FILES[k][0], FILES[k][1]
        return f"{b}: {f}: No such file or directory", False
    return f"bash: {b}: command not found", False

# ---------- decoy routes ----------
def page(n): return FileResponse(os.path.join(ST, n))
@app.get("/")
async def index(req: Request):
    await track(req, "page_view", "Recon", "/", "Landing page viewed"); return page("portal.html")
@app.get("/admin-login")
async def admin_login_page(req: Request):
    await track(req, "page_view", "Recon", "/admin-login", "Admin login page viewed"); return page("portal.html")
SQLI = re.compile(r"('|\")\s*(or|and)\s*('|\"|\d|\w+\s*=)|--|/\*|union\s+select|;\s*(drop|select|insert)|'\s*=\s*'|\bor\b\s+1\s*=\s*1", re.I)
WEAK = {("admin", "admin123"), ("root", "toor"), ("admin", "admin"), ("admin", "password"), ("administrator", "password123"), ("root", "root"), ("test", "test"), ("admin", "123456")}
@app.post("/admin-login")
async def do_login(req: Request):
    is_json = "json" in req.headers.get("content-type", "")
    try:
        d = await req.json() if is_json else dict(await req.form())
    except Exception: d = {}
    u = str(d.get("username", ""))[:200]; p = str(d.get("password", ""))[:200]; ok = False
    if SQLI.search(u) or SQLI.search(p): await track(req, "login_sqli", "SQL Injection", "/admin-login", f"user={u!r} pass={p!r}"); ok = True
    elif (u.lower(), p) in WEAK: await track(req, "login_weak", "Brute Force", "/admin-login", f"Weak credential accepted {u}:{p}"); ok = True
    else:
        await track(req, "login_fail", "Brute Force", "/admin-login", f"Failed login {u}:{p}"); await asyncio.sleep(0.4)
    if not ok:
        return JSONResponse({"ok": False, "error": "Invalid username or password."}, 401) if is_json else HTMLResponse("<h3>Invalid username or password.</h3><a href='/admin-login'>Back</a>", 401)
    tok = hashlib.sha256((req.state.sid + SECRET).encode()).hexdigest()[:24]
    r = JSONResponse({"ok": True, "redirect": "/internal-vault"}) if is_json else RedirectResponse("/internal-vault", 303)
    r.set_cookie("nx_auth", tok, httponly=True, samesite="lax"); return r
@app.get("/internal-vault")
async def vault(req: Request):
    if not vault_ok(req):
        await track(req, "unauth_vault", "Recon", "/internal-vault", "Direct vault access without login"); return RedirectResponse("/admin-login")
    await track(req, "vault_access", "Recon", "/internal-vault", "Entered fake internal vault"); return page("vault.html")
@app.post("/api/v1/terminal/exec")
async def term(req: Request):
    if not vault_ok(req): return JSONResponse({"error": "unauthorized"}, 401)
    try: cmd = str((await req.json()).get("cmd", ""))[:500]
    except Exception: cmd = ""
    out, sens = fake_exec(cmd); await asyncio.sleep(0.15)
    await track(req, "command", "Command Execution", "/terminal", ("[SENSITIVE] " if sens else "") + cmd)
    return {"output": out}
@app.get("/download/passwords_backup.csv")
async def dl(req: Request):
    if not vault_ok(req): return RedirectResponse("/admin-login")
    await track(req, "download", "Data Exfiltration", "/download/passwords_backup.csv", "Downloaded decoy passwords_backup.csv")
    b = io.StringIO(); w = csv.writer(b); w.writerow(["id", "username", "email", "password_md5", "plaintext_legacy"])
    for u in users(40, 11): w.writerow([u["id"], u["email"].split("@")[0], u["email"], u["pwd_hash"], "Spring" + str(2020 + u["id"] % 5) + "!"])
    return Response(b.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=passwords_backup.csv"})
@app.get("/api/v1/users/export")
async def export(req: Request, limit: int = 50, offset: int = 0):
    limit = max(1, min(limit, 200)); await track(req, "api_scrape", "API Scraping", "/api/v1/users/export", f"limit={limit} offset={offset} ua={req.headers.get('user-agent','')[:80]}")
    return {"status": "ok", "count": limit, "offset": offset, "data": users(limit, 5 + offset)}
@app.post("/api/v1/telemetry")
async def telemetry(req: Request):
    try: d = await req.json()
    except Exception: return {"ok": 1}
    sid = req.state.sid
    if not run("select 1 from sessions where id=?", (sid,)): return {"ok": 1}
    ks = [int(x) for x in d.get("ks", []) if isinstance(x, (int, float))][:200]
    old = json.loads(run("select ks from sessions where id=?", (sid,))[0]["ks"] or "[]")
    fp = {k: str(d.get(k, ""))[:120] for k in ("screen", "tz", "lang", "platform", "cores", "mem", "touch", "canvas")}
    run("update sessions set ks=?, fp=? where id=?", (json.dumps((old + ks)[-300:]), json.dumps(fp), sid)); rescore(sid); return {"ok": 1}
@app.get("/robots.txt")
async def robots(req: Request):
    await track(req, "robots", "Recon", "/robots.txt", "robots.txt fetched")
    return PlainTextResponse("User-agent: *\nDisallow: /internal-vault\nDisallow: /backup\nDisallow: /api/v1/users/export\n")
@app.exception_handler(StarletteHTTPException)
async def nf(req: Request, exc):
    p = req.url.path
    if exc.status_code == 404 and not p.startswith(("/soc", "/ws", "/assets")): await track(req, "probe", "Recon", p, f"{req.method} probe of non-existent path")
    return HTMLResponse("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>", exc.status_code)

# ---------- SOC ----------
@app.get("/soc-dashboard")
async def soc_page(): return page("soc.html")
@app.post("/soc-login")
async def soc_login(req: Request):
    d = await req.json()
    if hmac.compare_digest(str(d.get("username", "")), SOC_USER) and hmac.compare_digest(str(d.get("password", "")), SOC_PASS):
        t = secrets.token_urlsafe(32); SOC_TOKENS.add(t); r = JSONResponse({"ok": True}); r.set_cookie("soc_token", t, httponly=True, samesite="strict"); return r
    await asyncio.sleep(1); return JSONResponse({"ok": False}, 401)
@app.post("/soc/logout")
async def soc_logout(req: Request):
    SOC_TOKENS.discard(req.cookies.get("soc_token", "")); return {"ok": True}
def guard(req): return None if soc_ok(req.cookies) else JSONResponse({"error": "unauthorized"}, 401)
@app.get("/soc/api/me")
async def me(req: Request): return guard(req) or {"user": SOC_USER}
@app.get("/soc/api/stats")
async def stats(req: Request):
    g = guard(req)
    if g: return g
    cats = {r["category"]: r["n"] for r in run("select category,count(*) n from events group by category")}
    cl = {r["classification"]: r["n"] for r in run("select classification,count(*) n from sessions group by classification")}
    top = run("select endpoint,count(*) n from events group by endpoint order by n desc limit 7")
    return {"categories": cats, "classes": cl, "top": top, "sessions": run("select count(*) n from sessions")[0]["n"], "events": run("select count(*) n from events")[0]["n"],
            "critical": run("select count(*) n from sessions where score>=75")[0]["n"], "last_hour": run("select count(*) n from events where ts>?", (time.time() - 3600,))[0]["n"]}
@app.get("/soc/api/sessions")
async def sessions(req: Request):
    return guard(req) or run("select id,ip,country,city,os,browser,classification,bot_prob,score,first_seen,last_seen,(select count(*) from events where sid=sessions.id) events from sessions order by last_seen desc limit 200")
@app.get("/soc/api/feed")
async def feed(req: Request):
    return guard(req) or run("select e.sid,e.ts,e.type,e.category,e.endpoint,e.detail,s.ip,s.country,s.city,s.classification,s.score from events e join sessions s on s.id=e.sid order by e.id desc limit 40")
def rules(ip):
    return {"iptables": f"sudo iptables -I INPUT -s {ip} -j DROP && sudo iptables -I FORWARD -s {ip} -j DROP", "ufw": f"sudo ufw insert 1 deny from {ip} to any",
            "nftables": f"sudo nft add rule inet filter input ip saddr {ip} drop"}
def dossier(sid):
    r = run("select * from sessions where id=?", (sid,))
    if not r: return None
    s = r[0]; s["headers"] = json.loads(s["headers"]); s["fp"] = json.loads(s["fp"]); s["reasons"] = json.loads(s["reasons"]); ks = json.loads(s.pop("ks"))
    s["keystrokes"] = {"samples": len(ks), "mean_ms": round(statistics.mean(ks), 1) if ks else None}
    s["events"] = run("select ts,type,category,endpoint,detail from events where sid=? order by ts", (sid,)); s["firewall_rules"] = rules(s["ip"]); return s
@app.get("/soc/api/sessions/{sid}")
async def one(sid: str, req: Request):
    g = guard(req)
    if g: return g
    return dossier(sid) or JSONResponse({"error": "not found"}, 404)
def safe(v):
    v = str(v); return "'" + v if v[:1] in "=+-@\t\r" else v
@app.get("/soc/api/sessions/{sid}/export")
async def exp(sid: str, req: Request, fmt: str = "json"):
    g = guard(req)
    if g: return g
    d = dossier(sid)
    if not d: return JSONResponse({"error": "not found"}, 404)
    if fmt == "csv":
        b = io.StringIO(); w = csv.writer(b)
        for k in ("ip", "country", "city", "isp", "os", "browser", "ua", "classification", "bot_prob", "score"): w.writerow(["# " + k, safe(d[k])])
        w.writerow(["# iptables", safe(d["firewall_rules"]["iptables"])]); w.writerow([]); w.writerow(["timestamp_utc", "type", "category", "endpoint", "detail"])
        for e in d["events"]: w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(e["ts"])), e["type"], e["category"], safe(e["endpoint"]), safe(e["detail"])])
        return Response(b.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=forensic_{sid[:8]}.csv"})
    return Response(json.dumps(d, indent=2), media_type="application/json", headers={"Content-Disposition": f"attachment; filename=forensic_{sid[:8]}.json"})
@app.websocket("/ws/soc")
async def ws_soc(ws: WebSocket):
    if not soc_ok(ws.cookies): await ws.close(code=4401); return
    await ws.accept(); hub.c.add(ws)
    try:
        while True: await ws.receive_text()
    except WebSocketDisconnect: pass
    finally: hub.c.discard(ws)
