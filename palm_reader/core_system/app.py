#!/usr/bin/env python
"""Palm Reader server: phones on the same Wi-Fi (or the internet) log in and use it.

  python app.py                    http on all network cards, port 5000 (phone camera: "Take photo")
  python app.py --https            https with a self-signed certificate (live webcam on phones too)
  python app.py --public-url https://palm.example.com   QR code points to your public address
  python manage_users.py add dara  create accounts (first run asks for an admin)

The server shows a QR code (terminal + http://localhost:5000/qr) -- scan it with the phone camera,
log in with username + password, and use the whole app on the phone. Each user sees only their
own saved readings; admins manage accounts at /admin.

OPEN MODE (default since 2026-12-26): no username/password needed. Every visitor gets a private guest
session automatically (their readings are saved under readings/guest-xxxxxxxx and only they can open them).
The admin page (/admin) still needs an admin login at /login.
  python app.py --login            require username + password again (old behaviour)
  set PALM_LOGIN=1                 same, via environment variable"""
import argparse
import os
import secrets
import socket
import sys
import threading
import webbrowser
from datetime import date, datetime, timedelta

from flask import Flask, jsonify, request, send_from_directory, abort, session, redirect, Response

import auth

import compat
import forecast as fc
import i18n
import reading as rd
import service

HERE = os.path.dirname(os.path.abspath(__file__))
READINGS = os.path.join(HERE, "readings")
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024          # 25 MB uploads


def _secret_key():
    p = os.path.join(HERE, ".secret_key")
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return open(p).read().strip()


app.secret_key = _secret_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(days=14), SESSION_COOKIE_NAME="palm_session")
SERVER_URL = {"url": "http://localhost:5000", "tls": "none"}  # set at start-up; the QR code points here
# Open mode: no login for visitors (default). --login or PALM_LOGIN=1 turns the login back on.
OPEN_MODE = {"on": os.environ.get("PALM_LOGIN", "").strip().lower() not in ("1", "on", "true", "yes")}
PUBLIC_PATHS = {"/login", "/logout", "/web/ui_text.js", "/web/login.html", "/favicon.ico", "/ca.crt", "/cert",
                "/web/cert.html", "/api/server"}


def _user():
    return session.get("user")


def _is_admin():
    return session.get("role") == "admin"


def _is_local():
    return request.remote_addr in ("127.0.0.1", "::1")


@app.before_request
def _guard():
    p = request.path
    if p in PUBLIC_PATHS:
        return None
    if p in ("/qr", "/qr.svg") and (_is_local() or _is_admin()):
        return None
    if _user():
        return None
    if OPEN_MODE["on"] and not p.startswith("/admin") and not p.startswith("/api/admin"):
        # open mode: give this browser its own private guest session (no username / password)
        session.permanent = True
        session["user"], session["role"] = "guest-" + secrets.token_hex(4), "guest"
        return None
    if p.startswith("/api/"):
        return jsonify({"error": "login", "login": True}), 401
    return redirect("/login?next=" + (p if p.startswith("/") and not p.startswith("//") else "/"))


@app.after_request
def _headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/api/") or request.path in ("/", "/admin"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------ login / logout / me
@app.get("/login")
def login_page():
    if _user() and session.get("role") != "guest":
        return redirect("/")
    if OPEN_MODE["on"] and request.args.get("admin") != "1" and not request.args.get("next", "").startswith("/admin"):
        return redirect("/")                                   # open mode: visitors never see the login form
    return send_from_directory(os.path.join(HERE, "web"), "login.html")


@app.post("/login")
def login_post():
    if not request.is_json:                                 # JSON only: blocks cross-site form posts
        return jsonify({"error": "bad_request"}), 400
    j = request.get_json(silent=True) or {}
    name, pw = (j.get("username") or "").strip().lower()[:64], j.get("password") or ""
    ip = request.remote_addr or "?"
    if auth.blocked(ip, name):
        return jsonify({"error": "too_many"}), 429
    role = auth.verify(name, pw)
    if not role:
        auth.record_fail(ip, name)
        return jsonify({"error": "bad_login"}), 401
    auth.clear_fails(ip, name)
    session.clear()
    session.permanent = bool(j.get("remember", True))
    session["user"], session["role"] = name, role
    nxt = j.get("next") or "/"
    if not (isinstance(nxt, str) and nxt.startswith("/") and not nxt.startswith("//")):
        nxt = "/"
    return jsonify({"ok": True, "next": nxt})


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect("/" if OPEN_MODE["on"] else "/login")


@app.get("/api/me")
def me():
    return jsonify({"user": _user(), "role": session.get("role"), "open": OPEN_MODE["on"]})


# ------------------------------------------------------------------ QR code for phones
def _qr_svg(text):
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathFillImage, box_size=12, border=3)
    return img.to_string(encoding="unicode")


def _entry_path():
    return "/" if OPEN_MODE["on"] else "/login"


@app.get("/qr.svg")
def qr_svg():
    return Response(_qr_svg(SERVER_URL["url"] + _entry_path()), mimetype="image/svg+xml")


@app.get("/qr")
def qr_page():
    url = SERVER_URL["url"]
    ep = _entry_path()
    step3 = (("3. The Palm Reader opens -- no login needed.", "3. 打开手相页面 -- 无需登录。",
              "៣. កម្មវិធីអានបាតដៃបើកឡើង -- មិនចាំបាច់ចូលប្រើ។") if OPEN_MODE["on"] else
             ("3. Log in with your username and password.", "3. 用你的用户名和密码登录。",
              "៣. ចូលដោយឈ្មោះអ្នកប្រើ និងពាក្យសម្ងាត់។"))
    lan = SERVER_URL.get("tls") != "public"            # a tunnel / public address works from any network
    s1 = (("1. Connect the phone to the same Wi-Fi.<br>", "1. 手机连接同一个 Wi-Fi。<br>", "១. ភ្ជាប់ទូរស័ព្ទទៅ Wi-Fi តែមួយ។<br>")
          if lan else ("1. Any Wi-Fi or mobile data works.<br>", "1. 任何 Wi-Fi 或移动数据都可以。<br>",
                       "១. Wi-Fi ឬទិន្នន័យទូរស័ព្ទណាមួយក៏បាន។<br>"))
    if not url.startswith("https"):
        https_note = ("<p class=n>Live camera on phones needs https: start with <code>--https</code> (this Wi-Fi) or "
                      "<code>--tunnel</code> (trusted, any network). Over http, phones use <b>Take photo</b> instead.</p>")
    elif SERVER_URL.get("tls") == "local":
        https_note = (f"<p class=n>First time on a phone: a certificate warning appears -- tap <b>Advanced &rarr; Proceed</b> "
                      f"(iPhone: <b>Show Details &rarr; visit this website</b>). No-warning setup: "
                      f"<a style='color:#f2c46d' href='{url}/cert'>{url}/cert</a></p>")
    else:
        https_note = ""
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Palm Reader -- scan to open</title><style>
body{{margin:0;background:#14101f;color:#eee6d8;font-family:system-ui,'Segoe UI','Khmer OS','Khmer UI','Microsoft YaHei',sans-serif;
display:flex;flex-direction:column;align-items:center;padding:30px 16px;text-align:center}}
h1{{font-family:Georgia,serif;font-weight:normal;color:#f2c46d;margin:0 0 6px}} .qr{{background:#fff;border-radius:18px;padding:14px;margin:18px 0}}
.qr svg{{width:min(70vw,420px);height:auto;display:block}} .url{{font-size:20px;color:#f2c46d;word-break:break-all}}
ol{{text-align:left;max-width:520px;line-height:1.8}} .n{{color:#d9a066;max-width:560px}} code{{color:#f2c46d}}
.l{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;max-width:900px;margin-top:10px}} .l div{{background:#1d1730;border:1px solid #3b3152;border-radius:12px;padding:10px 14px;text-align:left;font-size:15px;line-height:1.7}}
@media(max-width:760px){{.l{{grid-template-columns:1fr}}}}</style></head><body>
<h1>&#9995; Palm Reader</h1><div>Scan with your phone camera &middot; 用手机相机扫码 &middot; ស្កេនដោយកាមេរ៉ាទូរស័ព្ទ</div>
<div class="qr">{_qr_svg(url + ep)}</div><div class="url">{url}{ep}</div>
<div class="l"><div><b>English</b><br>{s1[0]}2. Scan the code.<br>{step3[0]}</div>
<div><b>中文</b><br>{s1[1]}2. 扫描二维码。<br>{step3[1]}</div>
<div><b>ខ្មែរ</b><br>{s1[2]}២. ស្កេនកូដ QR។<br>{step3[2]}</div></div>
{https_note}</body></html>"""


# ------------------------------------------------------------------ secure connection help for phones
@app.get("/ca.crt")
def ca_crt():
    p = os.path.join(CERT_DIR, "ca.pem")
    if SERVER_URL.get("tls") != "local" or not os.path.exists(p):
        abort(404)
    return send_from_directory(CERT_DIR, "ca.pem", mimetype="application/x-x509-ca-cert",
                               as_attachment=True, download_name="palm-reader-ca.crt")


@app.get("/cert")
def cert_help():
    return send_from_directory(os.path.join(HERE, "web"), "cert.html")


@app.get("/api/server")
def server_info():
    return jsonify({"url": SERVER_URL["url"], "tls": SERVER_URL.get("tls", "none")})


# ------------------------------------------------------------------ admin: accounts
@app.get("/admin")
def admin_page():
    if not _is_admin():
        if OPEN_MODE["on"]:
            return redirect("/login?next=/admin")              # open mode: sign in as admin first
        abort(403)
    return send_from_directory(os.path.join(HERE, "web"), "admin.html")


@app.get("/api/admin/users")
def admin_users():
    if not _is_admin():
        abort(403)
    return jsonify({"users": auth.users(), "me": _user(), "url": SERVER_URL["url"]})


@app.post("/api/admin/users")
def admin_users_post():
    if not _is_admin() or not request.is_json:
        abort(403)
    j = request.get_json(silent=True) or {}
    act, name = j.get("action"), (j.get("username") or "").strip().lower()
    try:
        if act == "add":
            auth.add(name, j.get("password") or "", j.get("role") or "user")
        elif act == "passwd":
            auth.set_password(name, j.get("password") or "")
        elif act == "delete":
            if name == _user():
                raise ValueError("You cannot delete your own account while logged in.")
            auth.delete(name)
        else:
            raise ValueError("Unknown action.")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "users": auth.users()})


@app.get("/")
def index():
    return send_from_directory(os.path.join(HERE, "web"), "index.html")


@app.get("/web/<path:name>")
def web_file(name):
    return send_from_directory(os.path.join(HERE, "web"), name)


@app.get("/api/status")
def status():
    d = service.detector()
    return jsonify({"hand_model": d.kind or "outline", "focuses": list(rd.FOCUSES)})


@app.post("/api/check")
def check():
    f = request.files.get("frame")
    if not f:
        return jsonify({"ok": False, "message": "no frame"}), 400
    try:
        hand = "left" if request.form.get("hand") == "left" else "right"
        return jsonify(service.live_check(service.decode_image(f.read()), hand, _lang(request.form)))
    except ValueError:
        return jsonify({"ok": False, "message": "bad frame"}), 400


def _lang(src):
    return i18n.norm((src or {}).get("lang"))


def _bad(msg, src=None):
    return jsonify({"error": i18n.t(_lang(src), msg)}), 400


@app.post("/api/read")
def read():
    form = request.form
    name = (form.get("name") or "").strip()[:60] or "Friend"
    try:
        bday = datetime.strptime(form.get("birthday", ""), "%Y-%m-%d").date()
    except ValueError:
        return _bad("Please enter your birthday.", form)
    if bday > date.today() or bday.year < 1900:
        return _bad("That birthday does not look right.", form)
    hand = "left" if form.get("hand") == "left" else "right"
    focus = form.get("focus") if form.get("focus") in rd.FOCUSES else "general"
    f = request.files.get("palm")
    if not f:
        return _bad("Please capture or upload a palm photo.", form)
    try:
        img = service.decode_image(f.read())
        past = request.files.get("past_palm")
        past_img = service.decode_image(past.read()) if past else None
    except ValueError:
        return _bad("That file is not a picture (use JPG or PNG).", form)
    try:
        res = service.run(name, bday, hand, focus, img, past_img, os.path.join(READINGS, _user()), _lang(form),
                          save=form.get("save", "1") != "0")
        if res.get("report"):
            res["report"] = f"{_user()}/{res['report']}"
        return jsonify(res)
    except Exception as exc:                       # never show a stack trace on the page
        app.logger.exception("reading failed")
        return jsonify({"error": f"Reading failed: {exc}"}), 500


@app.post("/api/forecast")
def forecast_api():
    j = request.get_json(silent=True) or {}
    try:
        bday = datetime.strptime(j.get("birthday", ""), "%Y-%m-%d").date()
    except ValueError:
        return _bad("Please enter your birthday.", j)
    period = j.get("period", "day")
    try:
        target = fc.parse_target(period, j.get("value"))
    except (ValueError, TypeError):
        return _bad("Please choose a valid day, month or year.", j)
    focus = j.get("focus") if j.get("focus") in rd.FOCUSES else "general"
    lines = j.get("lines") if isinstance(j.get("lines"), dict) else None
    return jsonify(fc.forecast((j.get("name") or "Friend")[:60], bday, period, target, lines, focus, _lang(j)))


@app.post("/api/calendar")
def calendar_api():
    j = request.get_json(silent=True) or {}
    try:
        bday = datetime.strptime(j.get("birthday", ""), "%Y-%m-%d").date()
        year = int(j.get("year"))
        if not 1900 <= year <= 2200:
            raise ValueError
        month = int(j.get("month") or 1)
        if not 1 <= month <= 12:
            raise ValueError
    except (ValueError, TypeError):
        return _bad("Please enter your birthday and a valid month / year.", j)
    focus = j.get("focus") if j.get("focus") in rd.FOCUSES else "general"
    lines = j.get("lines") if isinstance(j.get("lines"), dict) else None
    name = (j.get("name") or "Friend")[:60]
    if j.get("view") == "year":
        return jsonify(fc.calendar_year(name, bday, year, lines, focus, _lang(j)))
    return jsonify(fc.calendar_month(name, bday, year, month, lines, focus, _lang(j)))


@app.post("/api/match")
def match_api():
    j = request.get_json(silent=True) or {}
    try:
        bday = datetime.strptime(j.get("birthday", ""), "%Y-%m-%d").date()
    except ValueError:
        return _bad("Please enter your birthday.", j)
    try:
        pbday = datetime.strptime(j.get("partner_birthday", ""), "%Y-%m-%d").date()
        if pbday > date.today() or pbday.year < 1900:
            raise ValueError
    except ValueError:
        return _bad("Please choose your partner's birthday.", j)
    lines = j.get("lines") if isinstance(j.get("lines"), dict) else None
    return jsonify(compat.match((j.get("name") or "Friend")[:60], bday, (j.get("partner_name") or "")[:60] or
                                i18n.t(_lang(j), "Partner"), pbday, lines, _lang(j)))


@app.get("/readings/<path:sub>")
def saved(sub):
    if sub.split("/", 1)[0] != _user() and not _is_admin():          # only your own readings
        abort(404)
    full = os.path.abspath(os.path.join(READINGS, sub))
    if not full.startswith(os.path.abspath(READINGS) + os.sep) or not os.path.isfile(full):
        abort(404)
    return send_from_directory(READINGS, sub)


def lan_ip():
    """this computer's address on the local network (no traffic is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


CERT_DIR = os.path.join(HERE, "certs")


def local_ca_cert(ip):
    """https for the LAN without buying a certificate:
    certs/ca.pem + ca.key   -- this server's own small certificate authority (made once, 10 years);
                               phones can install it once (/cert page) and then show no warning
    certs/cert.pem + key.pem -- the server certificate for this PC's address, signed by that CA
                               (remade when the address changes or 30 days before it expires)."""
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    os.makedirs(CERT_DIR, exist_ok=True)
    p = {n: os.path.join(CERT_DIR, n) for n in ("ca.pem", "ca.key", "cert.pem", "key.pem", "ip.txt")}
    now = datetime.utcnow()

    def save_key(k, path):
        with open(path, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    if os.path.exists(p["ca.pem"]) and os.path.exists(p["ca.key"]):
        ca_cert = x509.load_pem_x509_certificate(open(p["ca.pem"], "rb").read())
        ca_key = serialization.load_pem_private_key(open(p["ca.key"], "rb").read(), None)
    else:
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Palm Reader Local CA"),
                             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Palm Reader")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                content_commitment=False, key_encipherment=False,
                                                data_encipherment=False, key_agreement=False,
                                                encipher_only=False, decipher_only=False), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
                   .sign(ca_key, hashes.SHA256()))
        save_key(ca_key, p["ca.key"])
        with open(p["ca.pem"], "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    fresh = False
    if os.path.exists(p["cert.pem"]) and os.path.exists(p["ip.txt"]) and open(p["ip.txt"]).read().strip() == ip:
        old = x509.load_pem_x509_certificate(open(p["cert.pem"], "rb").read())
        end = getattr(old, "not_valid_after_utc", None) or old.not_valid_after
        fresh = end.replace(tzinfo=None) - now > timedelta(days=30) and old.issuer == ca_cert.subject
    if not fresh:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)]))
                .issuer_name(ca_cert.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=397))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                            x509.IPAddress(ipaddress.ip_address(ip)),
                                                            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        save_key(key, p["key.pem"])
        with open(p["cert.pem"], "wb") as f:       # leaf + CA = full chain
            f.write(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
        with open(p["ip.txt"], "w") as f:
            f.write(ip)
    return p["cert.pem"], p["key.pem"]


def start_tunnel(port):
    """Cloudflare quick tunnel: a trusted https address (https://xxxx.trycloudflare.com) that every phone
    accepts without warnings, from any network. Needs the free 'cloudflared' program and internet."""
    import atexit
    import re
    import shutil
    import subprocess
    exe = os.environ.get("CLOUDFLARED") or shutil.which("cloudflared") or shutil.which("cloudflared.exe")
    if not exe:
        print("\n'cloudflared' is not installed. Install it, then start again with --tunnel:")
        print("  Windows:  winget install --id Cloudflare.cloudflared")
        print("  macOS:    brew install cloudflared      Linux: see developers.cloudflare.com/cloudflare-one/")
        sys.exit(1)
    proc = subprocess.Popen([exe, "tunnel", "--url", f"http://127.0.0.1:{port}", "--no-autoupdate"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    atexit.register(proc.terminate)
    found = {}

    def reader():
        for line in proc.stdout:
            u = parse_tunnel_url(line)
            if u and "url" not in found:
                found["url"] = u
    threading.Thread(target=reader, daemon=True).start()
    for _ in range(300):                                  # up to 30 s
        if "url" in found or proc.poll() is not None:
            break
        threading.Event().wait(0.1)
    if "url" not in found:
        proc.terminate()
        sys.exit("Could not start the Cloudflare tunnel (no internet?). Start without --tunnel, or use --https.")
    return found["url"]


def parse_tunnel_url(line):
    import re
    for m in re.finditer(r"https://([a-z0-9-]+)\.trycloudflare\.com", line or ""):
        if m.group(1) != "api":                            # cloudflared also logs its own api address
            return m.group(0)
    return None


def first_admin():
    if auth.count():
        return
    print("\nNo accounts yet -- create the first ADMIN account.")
    if not sys.stdin.isatty():
        sys.exit("Run:  python manage_users.py add <name> --admin   then start the server again.")
    import manage_users
    while True:
        name = input("Admin username: ").strip()
        try:
            auth.add(name, manage_users.ask_password(), "admin")
            print(f"Admin '{name.lower()}' created. Add more users with: python manage_users.py add <name>\n")
            return
        except ValueError as e:
            print(" ", e)


def print_qr(url):
    try:
        import qrcode
        q = qrcode.QRCode(border=1)
        q.add_data(url)
        q.print_ascii(invert=True)
    except Exception as e:                                   # terminal without block characters
        print(f"(QR in terminal not available: {e})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="0.0.0.0", help="0.0.0.0 = reachable from phones (default); 127.0.0.1 = this PC only")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--https", action="store_true", help="https with a self-signed certificate (live camera on phones)")
    ap.add_argument("--cert", help="your own certificate (PEM) for https")
    ap.add_argument("--key", help="key for --cert")
    ap.add_argument("--public-url", help="address phones should open, e.g. https://palm.example.com (behind a proxy)")
    ap.add_argument("--tunnel", action="store_true",
                    help="trusted https address via a free Cloudflare quick tunnel (needs cloudflared + internet)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--login", action="store_true",
                    help="require username + password (default: open mode, no login for visitors)")
    a = ap.parse_args()
    if a.login:
        OPEN_MODE["on"] = False
    if not OPEN_MODE["on"]:
        first_admin()                                   # open mode: admin account only needed for /admin
    if a.tunnel:
        a.host, a.https, a.cert = "127.0.0.1", False, None     # the tunnel brings phones in; nothing else listens
        a.public_url = start_tunnel(a.port)
    ip = lan_ip() if a.host == "0.0.0.0" else a.host
    use_tls = bool(a.https or a.cert)
    scheme = "https" if use_tls else "http"
    url = (a.public_url or f"{scheme}://{ip}:{a.port}").rstrip("/")
    SERVER_URL["tls"] = "local" if (use_tls and not a.cert) else ("public" if url.startswith("https") else "none")
    SERVER_URL["url"] = url
    if use_tls or url.startswith("https"):
        app.config["SESSION_COOKIE_SECURE"] = True
    if (a.public_url or a.tunnel) and a.host in ("127.0.0.1", "localhost"):
        # behind a reverse proxy (Caddy / nginx): trust ITS X-Forwarded-For / -Proto, so the login
        # protection sees each phone's real address
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    service.detector()                                  # load / download the hand model before the first visit
    print("\n" + "=" * 64)
    entry = url + ("/" if OPEN_MODE["on"] else "/login")
    print(f"  Palm Reader server        {entry}")
    print(f"  Login                     {'OFF (open mode: no username/password; --login to require it)' if OPEN_MODE['on'] else 'ON'}")
    print(f"  QR code page (this PC)    {scheme}://localhost:{a.port}/qr")
    print(f"  Admin (accounts)          {url}/admin")
    print("=" * 64)
    print("Scan with a phone (any network):" if a.public_url else "Scan with a phone on the same Wi-Fi:")
    print_qr(entry)
    if a.host == "0.0.0.0" and not a.public_url:
        print("If the phone cannot open it: allow the port in the firewall (Windows, as admin):")
        print(f'  netsh advfirewall firewall add rule name="Palm Reader" dir=in action=allow protocol=TCP localport={a.port}')
    if not url.startswith("https"):
        print("Phones: the LIVE camera needs https. Start with --https (this Wi-Fi) or --tunnel (trusted, any network).")
        print("        Over http, phones can still use 'Take photo' (opens the phone camera).")
    elif SERVER_URL["tls"] == "local":
        print(f"Phones: first visit shows a certificate warning (tap Advanced -> Proceed), or install the")
        print(f"        certificate once for no warnings: {url}/cert")
    print("(Ctrl+C to stop)\n")
    if not a.no_browser:
        threading.Timer(1.5, lambda: webbrowser.open(f"{scheme}://localhost:{a.port}/qr")).start()
    if use_tls:
        ctx = (a.cert, a.key) if a.cert else local_ca_cert(ip if ip not in ("0.0.0.0", "") else "127.0.0.1")
        app.run(host=a.host, port=a.port, threaded=True, ssl_context=ctx)
        return
    try:
        from waitress import serve
        serve(app, host=a.host, port=a.port, threads=8)
    except ImportError:
        app.run(host=a.host, port=a.port, threaded=True)


if __name__ == "__main__":
    main()
