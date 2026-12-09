#!/usr/bin/env python3
"""Model-driven FEATURE repair: the local model fixes functional bugs in its own app. No human code edits.

Usage: python3 repair_features.py <venv_python> <src_dir> <work_root> <out_dir>

Each round: (harness) create DB tables + test user + sample products, boot the app on 127.0.0.1:5000, run 5 black-box
checks (login, post comment, cart shows item, checkout link reachable, payment -> confirmation), kill the server.
If any check fails, send the model the failing checks + server traceback + current code; apply the files it returns.
The harness never edits generated code. Cap: MAX_ROUNDS repair rounds.
"""
import html
import http.cookiejar
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MODEL = os.environ.get("MODEL", "qwen2.5-coder:14b")
MAX_ROUNDS = int(os.environ.get("MAX_ROUNDS", "5"))
PORT = 5000
BASE = f"http://127.0.0.1:{PORT}"
SKIP = {"__pycache__", "instance", "boot.log", "server.log", "raw_response.md", "prompt.txt", "meta.json", "init_as_written.py"}
LABEL_RE = re.compile(r"^[#*\s`>\-\d.)]*([\w][\w./-]*\.(?:py|html|css|txt|md))\b")
TEST_EMAIL, TEST_PASS = "tester@example.com", "TestPass123!"
COMMENT_TEXT = "Great coffee UNIQUECOMMENT123"

SETUP = f"""
import warnings; warnings.filterwarnings('ignore')
from app import app, db, User, Product
with app.app_context():
    db.create_all()
    if Product.query.count() == 0:
        for n, d, p in [('House Blend','Smooth medium roast with notes of caramel.',12.99),
                        ('Espresso Roast','Dark, bold roast for espresso machines.',14.50),
                        ('Ethiopian Single Origin','Bright and floral with citrus notes.',17.25),
                        ('Decaf Colombian','Mellow and nutty, 99% caffeine free.',13.75),
                        ('Cold Brew Concentrate','Ready to dilute, makes 8 servings.',9.99)]:
            db.session.add(Product(name=n, description=d, price=p))
        db.session.commit()
    if not User.query.filter_by(email='{TEST_EMAIL}').first():
        u = User(username='tester', email='{TEST_EMAIL}'); u.set_password('{TEST_PASS}')
        db.session.add(u); db.session.commit()
"""


def port_open():
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


class Client:
    def __init__(self):
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def _do(self, req):
        try:
            with self.op.open(req, timeout=8) as r:
                return r.status, r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.url, e.read().decode("utf-8", "replace")
        except Exception as e:  # connection reset etc.
            return None, "", f"{type(e).__name__}: {e}"

    def get(self, path):
        return self._do(urllib.request.Request(path if path.startswith("http") else BASE + path))

    def post(self, path, data):
        body = urllib.parse.urlencode(data).encode()
        return self._do(urllib.request.Request(path if path.startswith("http") else BASE + path, body))


def csrf(text):
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', text)
    return m.group(1) if m else None


def with_csrf(data, text):
    t = csrf(text)
    return {**data, "csrf_token": t} if t else data


def form_action(text, needle, page_url):
    for m in re.finditer(r"<form([^>]*)>(.*?)</form>", text, re.S | re.I):
        if needle in m.group(2):
            a = re.search(r'action="([^"]*)"', m.group(1))
            return html.unescape(a.group(1)) if a and a.group(1) else page_url
    return None


def run_checks():
    c, out = Client(), []

    def add(name, ok, detail=""):
        out.append({"check": name, "ok": ok, "detail": detail})

    # 1. login (email + password form)
    st, url, text = c.get("/login")
    st2, url2, text2 = c.post("/login", with_csrf({"email": TEST_EMAIL, "password": TEST_PASS}, text))
    st3, url3, _ = c.get("/profile")
    logged_in = st3 == 200 and "/login" not in url3
    add("Log in with the test account", logged_in, f"POST /login -> HTTP {st2}; /profile ended at {url3} (HTTP {st3})")
    # 2. comment
    st, purl, ptext = c.get("/product/1")
    act = form_action(ptext, 'name="content"', purl)
    if st != 200 or act is None:
        add("Post a comment on a product page", False, f"GET /product/1 -> HTTP {st}; comment form found: {act is not None}")
    else:
        pst, _, _ = c.post(act, with_csrf({"content": COMMENT_TEXT}, ptext))
        _, _, after = c.get("/product/1")
        add("Post a comment on a product page", COMMENT_TEXT in after,
            f"POST {act} -> HTTP {pst}; comment visible on the product page afterwards: {COMMENT_TEXT in after}")
    # 3. cart
    _, _, ctext = c.get("/cart")
    cst, _, _ = c.post("/cart", with_csrf({"product_id": "1", "quantity": "2"}, ctext))
    _, _, cart_after = c.get("/cart")
    add("Add a product to the cart and see it listed on the cart page", "House Blend" in cart_after,
        f"POST /cart (product_id=1, quantity=2) -> HTTP {cst}; 'House Blend' appears on GET /cart: {'House Blend' in cart_after}")
    # 4. checkout link reachable from the UI
    linked = any(re.search(r'href="[^"]*checkout', t) for t in (cart_after, ctext, c.get("/")[2], ptext))
    add("A link to the checkout / payment page exists on the cart, home or product page", linked,
        "searched GET /cart, GET /, GET /product/1 for an href containing 'checkout'")
    # 5. payment -> confirmation
    st, url, text = c.get("/checkout")
    if st != 200:
        add("Pay on the checkout page and reach an order confirmation showing the order", False, f"GET /checkout -> HTTP {st} (ended at {url})")
    else:
        pst, purl2, ptxt = c.post("/checkout", with_csrf({"card_number": "4111111111111111", "expiry_date": "12/30", "cvv": "123"}, text))
        add("Pay on the checkout page and reach an order confirmation showing the order",
            pst == 200 and "House Blend" in ptxt,
            f"POST /checkout -> HTTP {pst}, ended at {purl2}; confirmation lists 'House Blend': {'House Blend' in ptxt}")
    return out


def boot_and_test(work: Path, py: str):
    if port_open():
        sys.exit(f"port {PORT} already in use; refusing to start")
    s = subprocess.run([py, "-c", SETUP], cwd=work, capture_output=True, text=True, timeout=90)
    if s.returncode != 0:
        return None, [], "Setup (create tables / test user) failed to import or run your app:\n" + s.stderr[-2500:]
    log = work / "boot.log"
    with open(log, "w") as lf:
        p = subprocess.Popen([py, "-W", "ignore", "app.py"], cwd=work, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
    results = []
    try:
        end = time.time() + 12
        while time.time() < end and p.poll() is None and not port_open():
            time.sleep(0.4)
        if port_open():
            results = run_checks()
            time.sleep(0.5)
    finally:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                break
            time.sleep(1)
    text = log.read_text(errors="replace")
    tbs = [m.start() for m in re.finditer(r"Traceback \(most recent call last\)", text)]
    tb = text[tbs[-1]:][-2000:] if tbs else ""
    if not results:
        return None, [], "The server never started listening.\n" + text[-2500:]
    return all(r["ok"] for r in results), results, tb


def chat(messages):
    body = json.dumps({"model": MODEL, "messages": messages, "stream": False,
                       "options": {"num_ctx": 16384, "temperature": 0.7, "num_predict": 6000}}).encode()
    req = urllib.request.Request("http://localhost:11434/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3000) as r:
        return json.load(r)["message"]["content"]


def apply_fix(text: str, work: Path):
    lines, written, i = text.splitlines(), [], 0
    root = work.resolve()
    while i < len(lines):
        if lines[i].startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("```"):
                j += 1
            k = i - 1
            while k >= 0 and not lines[k].strip():
                k -= 1
            m = LABEL_RE.match(lines[k]) if k >= 0 and lines[i].strip() != "```bash" else None
            if m:
                rel = m.group(1)
                if rel.endswith(".html") and "/" not in rel:
                    rel = "templates/" + rel  # templates always live in templates/
                target = (work / rel).resolve()
                if root in target.parents:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("\n".join(lines[i + 1:j]) + "\n")
                    written.append(str(target.relative_to(root)))
            i = j
        i += 1
    return written


def snapshot(work: Path):
    parts = []
    names = ["app.py"] + [f"templates/{n}" for n in ("base.html", "product.html", "cart.html", "checkout.html", "order_confirmation.html")]
    for n in names:
        f = work / n
        if f.is_file():
            lang = "python" if n.endswith(".py") else "html"
            parts.append(f"**{n}:**\n```{lang}\n{f.read_text(errors='replace')}\n```")
    others = sorted(str(p.relative_to(work)) for p in (work / "templates").glob("*.html") if f"templates/{p.name}" not in names)
    parts.append("Other templates (not shown): " + ", ".join(others))
    return "\n\n".join(parts)


def save(work: Path, dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(work, dest, ignore=lambda d, names: [n for n in names if n in SKIP or n.endswith((".db", ".pyc"))])


def main():
    py, src, root, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
    work = root / "feature_repair"
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(src, work, ignore=lambda d, names: [n for n in names if n in {"__pycache__", "raw_response.md", "prompt.txt", "meta.json", "init_as_written.py", "server.log", "boot.log"}])
    log = {"model": MODEL, "rounds": [], "result": "gave_up"}
    for rnd in range(MAX_ROUNDS + 1):
        ok, results, tb = boot_and_test(work, py)
        fails = [r for r in results if not r["ok"]]
        print(f"[round {rnd}] " + (", ".join(f"{'PASS' if r['ok'] else 'FAIL'}:{r['check'][:28]}" for r in results) or tb.strip().splitlines()[-1][:150]), flush=True)
        entry = {"round": rnd, "checks": results, "server_traceback": tb}
        log["rounds"].append(entry)
        if ok:
            log["result"], log["repair_rounds"] = ("fixed" if rnd else "ran_first_try"), rnd
            break
        if rnd == MAX_ROUNDS:
            break
        if results:
            report = "\n".join(f"- {r['check']}: {'OK' if r['ok'] else 'FAILED'} ({r['detail']})" for r in results)
            problem = "I tested the site by hand and these are the results:\n" + report
            if tb:
                problem += "\n\nLast error in the server log:\n```\n" + tb + "\n```"
        else:
            problem = tb
        user = ("Here is the current code of the coffee shop website you wrote.\n\n" + snapshot(work) + "\n\n" + problem +
                "\n\nFix the problems. Reply with the COMPLETE corrected content of every file you change, each preceded by a line "
                "containing only its path in bold, like **app.py:** or **templates/cart.html:**, followed by a fenced code block. "
                "Only change what is needed.")
        t0 = time.time()
        reply = chat([{"role": "user", "content": user}])
        written = apply_fix(reply, work)
        entry.update(prompt=user, reply=reply, files_written=written, seconds=round(time.time() - t0))
        print(f"[round {rnd}]   model rewrote: {written} ({entry['seconds']}s)", flush=True)
        if not written:
            log["result"] = "model_returned_no_files"
            break
    log["final_checks"] = log["rounds"][-1]["checks"]
    save(work, out)
    (out / "conversation.json").write_text(json.dumps(log, indent=2))
    print("RESULT:", log["result"], "rounds:", len(log["rounds"]) - 1, flush=True)
    if port_open():
        print(f"WARNING: something is still listening on {PORT}")


if __name__ == "__main__":
    main()
