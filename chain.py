#!/usr/bin/env python3
"""
chain.py  -  زنجیره‌ی Xray + ساب‌سرور روی همان یک پورت

اجرا:   python3 chain.py
اختیاری: --sub URL  --port N (پورتی که روی سرور بسته)  --public-port N  --ip A.B.C.D

- IPv4 عمومی خودکار پیدا می‌شه
- پورت از متغیرهای محیطی هاست (SERVER_PORT / PORT / ...) یا کانفیگ قبلی خونده می‌شه
- یک پورت برای هر دو کار: اگه درخواست HTTP باشه ساب می‌ده، وگرنه ترافیک رو به Xray می‌ده
- لینک ساب:  http://IP:PORT/sub
"""
import argparse, asyncio, base64, copy, json, os, platform, re, secrets, shutil, signal, subprocess, sys, time, urllib.request, uuid, zipfile
from urllib.parse import urlsplit, parse_qs, unquote, quote

CFG = "/usr/local/etc/xray/config.json"
DIR = "/root/chain"
STATE = DIR + "/state.json"
SNI = "www.microsoft.com"  # دامنه‌ی ظاهری Reality
DEFAULT_SUB = "https://d2ztbvefu0as.powdery-rudder-fit.workers.dev/feed/Mahdi"
REFRESH_HOURS = 6

SUB64 = ""
XPORT = 10443  # پورت داخلی Xray (فقط روی 127.0.0.1)
TRANSPORT = "xhttp"  # xhttp (پیش‌فرض) یا tcp


def b64d(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def get_ip(forced=None):
    if forced:
        return forced
    for u in ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"):
        try:
            v = urllib.request.urlopen(u, timeout=8).read().decode().strip()
            if v.count(".") == 3:
                return v
        except Exception:
            pass
    sys.exit("IPv4 عمومی پیدا نشد؛ با --ip بده")


def ssh_port():
    try:
        return int(os.environ["SSH_CONNECTION"].split()[3])
    except Exception:
        return None


def get_bind_port(forced=None, st=None):
    sp = ssh_port()
    if forced:
        if forced == sp:
            sys.exit(f"پورت {forced} مال SSH است؛ یک پورت جدا از کنسول هاست اضافه کن")
        return forced
    for k in ("SERVER_PORT", "PORT", "P_SERVER_PORT", "APP_PORT"):
        v = os.environ.get(k, "")
        if v.isdigit() and int(v) != sp:
            return int(v)
    try:  # کانفیگ قدیمی خود کاربر (نه کانفیگ این اسکریپت)
        ib = json.load(open(CFG))["inbounds"][0]
        if ib.get("listen") != "127.0.0.1" and int(ib["port"]) != sp:
            return int(ib["port"])
    except Exception:
        pass
    if st and st.get("port"):
        return int(st["port"])
    if sys.stdin.isatty():
        v = input("پورتی که توی کنسول هاست باز کردی (پورت داخلی): ").strip()
        if v.isdigit() and int(v) != sp:
            return int(v)
    sys.exit("پورت پیدا نشد؛ با --port بده")


def get_public_port(forced, bind):
    if forced:
        return forced
    for k in ("PUBLIC_PORT", "EXTERNAL_PORT"):
        v = os.environ.get(k, "")
        if v.isdigit():
            return int(v)
    if sys.stdin.isatty():
        v = input(f"پورت عمومی؟ (اگه با {bind} فرق نداره فقط Enter بزن): ").strip()
        if v.isdigit():
            return int(v)
    return bind


def ensure_xray():
    if shutil.which("xray"):
        return
    name = {"x86_64": "Xray-linux-64.zip", "aarch64": "Xray-linux-arm64-v8a.zip"}.get(platform.machine())
    if not name:
        sys.exit("معماری سرور پشتیبانی نمی‌شه: " + platform.machine())
    print("در حال دانلود Xray ...", flush=True)
    url = "https://github.com/XTLS/Xray-core/releases/latest/download/" + name
    data = urllib.request.urlopen(url, timeout=120).read()
    open("/tmp/xray.zip", "wb").write(data)
    with zipfile.ZipFile("/tmp/xray.zip") as z:
        for n in ("xray", "geoip.dat", "geosite.dat"):
            if n in z.namelist():
                z.extract(n, "/usr/local/bin")
    os.chmod("/usr/local/bin/xray", 0o755)
    os.makedirs("/usr/local/etc/xray", exist_ok=True)


def stream(net, sec, p, addr):
    s = {"network": net, "security": sec if sec in ("tls", "reality") else "none"}
    host = p.get("host", "")
    path = p.get("path", "") or "/"
    if net == "ws":
        s["wsSettings"] = {"path": path, "headers": {"Host": host} if host else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p.get("serviceName") or p.get("path", ""),
                             "multiMode": p.get("mode") == "multi"}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, "host": host}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": path, "host": host, "mode": p.get("mode", "auto")}
    elif net == "tcp" and p.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path], "headers": {"Host": [host] if host else []}}}}
    if sec == "tls":
        t = {"serverName": p.get("sni") or host or addr,
             "allowInsecure": p.get("allowInsecure", p.get("insecure", "0")) in ("1", "true")}
        if p.get("fp"):
            t["fingerprint"] = p["fp"]
        if p.get("alpn"):
            t["alpn"] = p["alpn"].split(",")
        s["tlsSettings"] = t
    elif sec == "reality":
        s["realitySettings"] = {"serverName": p.get("sni", ""), "fingerprint": p.get("fp", "chrome"),
                                "publicKey": p.get("pbk", ""), "shortId": p.get("sid", ""),
                                "spiderX": p.get("spx", "")}
    return s


def parse(link):
    link = link.strip()
    if "://" not in link:
        return None
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        d = json.loads(b64d(link[8:]))
        p = {"host": d.get("host", ""), "path": d.get("path", ""), "sni": d.get("sni", ""),
             "alpn": d.get("alpn", ""), "fp": d.get("fp", ""), "headerType": d.get("type", ""),
             "mode": d.get("type", "")}
        net = d.get("net", "tcp")
        sec = "tls" if d.get("tls") == "tls" else "none"
        addr, port = d["add"], int(d["port"])
        ob = {"protocol": "vmess",
              "settings": {"vnext": [{"address": addr, "port": port, "users": [
                  {"id": d["id"], "alterId": int(d.get("aid", 0)), "security": d.get("scy", "auto")}]}]},
              "streamSettings": stream(net, sec, p, addr)}
        return d.get("ps", "vmess"), ob
    u = urlsplit(link)
    name = unquote(u.fragment) or u.hostname
    p = {k: v[0] for k, v in parse_qs(u.query).items()}
    net = p.get("type", "tcp")
    sec = p.get("security", "none")
    addr, port = u.hostname, u.port
    if scheme == "vless":
        user = {"id": unquote(u.username), "encryption": p.get("encryption", "none")}
        if p.get("flow"):
            user["flow"] = p["flow"]
        ob = {"protocol": "vless",
              "settings": {"vnext": [{"address": addr, "port": port, "users": [user]}]},
              "streamSettings": stream(net, sec, p, addr)}
    elif scheme == "trojan":
        if sec == "none":
            sec = "tls"
        ob = {"protocol": "trojan",
              "settings": {"servers": [{"address": addr, "port": port, "password": unquote(u.username)}]},
              "streamSettings": stream(net, sec, p, addr)}
    elif scheme == "ss":
        if u.password is None and "@" not in u.netloc:  # فرم قدیمی: ss://base64(all)
            raw = b64d(u.netloc).decode()
            cred, hp = raw.rsplit("@", 1)
            method, pw = cred.split(":", 1)
            addr, port = hp.rsplit(":", 1)
            port = int(port)
        else:
            try:
                cred = b64d(u.username).decode()
                method, pw = cred.split(":", 1)
            except Exception:
                method, pw = unquote(u.username), unquote(u.password)
        ob = {"protocol": "shadowsocks",
              "settings": {"servers": [{"address": addr, "port": port, "method": method, "password": pw}]},
              "streamSettings": {"network": "tcp"}}
    else:
        return None
    return name, ob



def load_state():
    if os.path.exists(STATE):
        return json.load(open(STATE))
    out = subprocess.run(["xray", "x25519"], capture_output=True, text=True).stdout
    priv = pub = ""
    for l in out.splitlines():
        v = l.split(":", 1)[-1].strip()
        k = l.lower()
        if "private" in k:
            priv = v
        elif "public" in k or "password" in k:
            pub = v
    if not priv or not pub:
        sys.exit("خروجی xray x25519 خونده نشد:\n" + out)
    return {"priv": priv, "pub": pub, "sid": secrets.token_hex(4), "uuids": {}}


def fetch_sub(url):
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayN/6.0"})
    body = urllib.request.urlopen(req, timeout=30).read().strip()
    try:
        text = body.decode()
        if "://" not in text.splitlines()[0]:
            raise ValueError
    except Exception:
        text = b64d(body.decode()).decode()
    items, seen = [], {}
    for line in text.splitlines():
        try:
            r = parse(line)
        except Exception as e:
            print("رد شد (خطا):", line[:60], e)
            continue
        if not r:
            continue
        name, ob = r
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            name = f"{name} ({seen[name]})"
        items.append((name, ob))
    return items


def xray_pids():
    """بدون pgrep/pkill (توی خیلی از کانتینرها نیستن) پروسه‌ها رو از /proc پیدا می‌کنه."""
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", errors="replace") as f:
                s = f.read()
        except OSError:
            continue
        name = s[s.find("(") + 1:s.rfind(")")]
        state = s[s.rfind(")") + 2:][:1]
        if name == "xray" and state != "Z":
            pids.append(int(d))
    return pids


def xray_running():
    return bool(xray_pids())


def stop_xray():
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in xray_pids():
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        for _ in range(30):
            if not xray_running():
                return
            time.sleep(0.1)


def restart_xray():
    """اول systemd؛ اگه نبود (مثلاً توی کانتینر) خودش xray رو اجرا می‌کنه."""
    if shutil.which("systemctl"):
        r = subprocess.run(["systemctl", "restart", "xray"], capture_output=True)
        if r.returncode == 0:
            return
    stop_xray()
    with open(DIR + "/xray.log", "a") as log:
        p = subprocess.Popen(["xray", "run", "-config", CFG], stdout=log,
                             stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(2)
    if p.poll() is not None:
        with open(DIR + "/xray.log", errors="replace") as f:
            raise RuntimeError("Xray اجرا نشد:\n" + f.read()[-800:])


def fix_plain(ob):
    """Xray جدید vless بدون رمزنگاری به آدرس عمومی رو رد می‌کنه، ولی به آدرس خصوصی (127.0.0.1) اجازه می‌ده.
    پس خروجی رو به یک پورت محلی می‌فرستیم و یک ورودی dokodemo همون ترافیک رو خام به سرور اصلی می‌رسونه."""
    try:
        if ob["protocol"] == "vless" and ob["streamSettings"].get("security") == "none":
            v = ob["settings"]["vnext"][0]
            ob["_fw"] = (v["address"], int(v["port"]))
            return True
    except Exception:
        pass
    return False


def inbound_stream(st):
    ss = {"network": TRANSPORT, "security": "reality", "realitySettings": {
        "dest": SNI + ":443", "serverNames": [SNI],
        "privateKey": st["priv"], "shortIds": [st["sid"]]}}
    if TRANSPORT == "xhttp":
        ss["xhttpSettings"] = {"path": st["xpath"], "mode": "auto"}
    return ss


def client_link(uid, ip, pport, st, name):
    base = (f"vless://{uid}@{ip}:{pport}?encryption=none&security=reality"
            f"&sni={SNI}&fp=chrome&pbk={st['pub']}&sid={st['sid']}")
    if TRANSPORT == "xhttp":
        base += f"&type=xhttp&path={quote(st['xpath'], safe='')}&mode=auto"
    else:
        base += "&flow=xtls-rprx-vision&type=tcp"
    return base + "#" + quote(name)


def make_cfg(entries, st):
    clients, outbounds, rules, extra_in = [], [], [], []
    for i, (name, ob, uid) in enumerate(entries):
        email, tag = f"u{i}", f"o{i}"
        c = {"id": uid, "email": email}
        if TRANSPORT == "tcp":
            c["flow"] = "xtls-rprx-vision"
        clients.append(c)
        ob = copy.deepcopy(ob)
        fw = ob.pop("_fw", None)
        if fw:
            lp = 20000 + i
            if lp in (XPORT, st.get("port")):
                lp += 1000
            ob["settings"]["vnext"][0]["address"] = "127.0.0.1"
            ob["settings"]["vnext"][0]["port"] = lp
            extra_in.append({"tag": f"fw{i}", "listen": "127.0.0.1", "port": lp,
                             "protocol": "dokodemo-door",
                             "settings": {"address": fw[0], "port": fw[1], "network": "tcp"}})
            rules.append({"type": "field", "inboundTag": [f"fw{i}"], "outboundTag": "direct"})
        ob["tag"] = tag
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": ["in"], "user": [email], "outboundTag": tag})
    outbounds += [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": XPORT, "protocol": "vless",
            "settings": {"clients": clients, "decryption": "none"},
            "streamSettings": inbound_stream(st),
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}}] + extra_in,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def build(args, st):
    """کانفیگ Xray و ساب جدید رو می‌سازه. اگه کانفیگ عوض شد True برمی‌گردونه."""
    global SUB64
    items = fetch_sub(args.sub)
    if not items:
        raise RuntimeError("هیچ کانفیگی از ساب خونده نشد")
    ip = get_ip(args.ip)
    pport = st["public_port"]
    entries = []
    for name, ob in items:
        if fix_plain(ob):
            print(f"توجه: «{name}» بدون رمزنگاری است (vless ساده؛ از مسیر محلی عبور می‌کنه)", flush=True)
        entries.append((name, ob, st["uuids"].setdefault(name, str(uuid.uuid4()))))

    old_text = open(CFG).read() if os.path.exists(CFG) else ""
    shown = set()
    while True:
        if not entries:
            raise RuntimeError("هیچ کانفیگ سالمی نموند")
        new_text = json.dumps(make_cfg(entries, st), indent=1, ensure_ascii=False)
        open(CFG, "w").write(new_text)
        os.chmod(CFG, 0o644)
        t = subprocess.run(["xray", "run", "-test", "-config", CFG], capture_output=True, text=True)
        if t.returncode == 0:
            break
        out = t.stdout + t.stderr
        m = re.search(r"outbound config with tag o(\d+)", out)
        if not m or int(m.group(1)) >= len(entries):
            open(CFG, "w").write(old_text)
            raise RuntimeError("کانفیگ خطا داره:\n" + out[-800:])
        bad = entries.pop(int(m.group(1)))
        reason = [l for l in out.splitlines() if "infra/conf" in l or "failed" in l.lower()]
        reason = (reason[-1] if reason else out.strip().splitlines()[-1])[-300:]
        if reason not in shown:
            shown.add(reason)
            print("علت رد شدن:", reason, flush=True)
        print(f"رد شد: {bad[0]}", flush=True)
        open(DIR + "/last_error.txt", "w").write(out)

    changed = new_text != old_text
    if changed or not xray_running():
        restart_xray()
    links = [client_link(uid, ip, pport, st, name) for name, ob, uid in entries]
    json.dump(st, open(STATE, "w"))
    SUB64 = base64.b64encode("\n".join(links).encode()).decode()
    open(DIR + "/links.txt", "w").write("\n".join(links))
    open(DIR + "/sub.txt", "w").write(SUB64)
    return ip, len(links), changed


# ---------- یک پورت برای ساب + Xray ----------
async def pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(r, w):
    try:
        first = await asyncio.wait_for(r.read(16), 10)
    except Exception:
        w.close()
        return
    if not first:
        w.close()
        return
    if first[:4] in (b"GET ", b"HEAD"):
        try:
            await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        except Exception:
            pass
        body = SUB64.encode()
        w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
                b"profile-update-interval: 6\r\nConnection: close\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" +
                (b"" if first[:4] == b"HEAD" else body))
        try:
            await w.drain()
        finally:
            w.close()
        return
    try:
        xr, xw = await asyncio.open_connection("127.0.0.1", XPORT)
    except Exception:
        w.close()
        return
    xw.write(first)
    await xw.drain()
    await asyncio.gather(pipe(r, xw), pipe(xr, w))


async def refresher(args, st):
    while True:
        await asyncio.sleep(REFRESH_HOURS * 3600)
        try:
            ip, n, ch = await asyncio.get_running_loop().run_in_executor(None, build, args, st)
            print(f"به‌روزرسانی شد: {n} کانفیگ (تغییر: {ch})", flush=True)
        except Exception as e:
            print("خطا در به‌روزرسانی:", e, flush=True)


async def serve(args, st):
    srv = await asyncio.start_server(handle, "0.0.0.0", st["port"])
    asyncio.create_task(refresher(args, st))
    async with srv:
        await srv.serve_forever()


def main():
    global XPORT, TRANSPORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--sub", default=DEFAULT_SUB)
    ap.add_argument("--port", type=int, help="پورتی که روی سرور بسته می‌شه")
    ap.add_argument("--public-port", type=int, help="پورت عمومی (اگه با پورت داخلی فرق داره)")
    ap.add_argument("--ip")
    ap.add_argument("--transport", choices=["xhttp", "tcp"], default="xhttp")
    args = ap.parse_args()
    os.makedirs(DIR, exist_ok=True)
    ensure_xray()
    st = load_state()
    st["port"] = get_bind_port(args.port, st)
    st["public_port"] = get_public_port(args.public_port, st["port"])
    TRANSPORT = args.transport
    st.setdefault("xpath", "/" + secrets.token_hex(4))
    if XPORT == st["port"]:
        XPORT += 1
    ip, n, ch = build(args, st)
    print(f"\n{n} کانفیگ ساخته شد | IPv4={ip} | پورت سرور={st['port']} | پورت عمومی={st['public_port']}")
    print(f"\nلینک ساب:  http://{ip}:{st['public_port']}/sub\n", flush=True)
    asyncio.run(serve(args, st))


if __name__ == "__main__":
    main()
