#!/usr/bin/env python3
"""Repair loop: boot a generated app, feed the error back to the local model, apply its fix, repeat.

Usage: python3 repair.py <venv_python> <workdir_root> <app_name> [<app_name> ...]
  e.g. python3 repair.py .../venv/bin/python /tmp/work naive_2 semi_3 detailed_2

The app is copied to <workdir_root>/<app_name> and run THERE (never inside the repo). Only source files are
copied back to llama3.1-8b/repaired/<app_name>/ at the end, with the full conversation in conversation.json.
Rules: the model only ever sees the traceback / HTTP status and the current code. No human edits.
The app runs on 127.0.0.1:5000 only, in its own process group that is killed after every attempt.
"""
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
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
MODEL = os.environ.get("MODEL", "llama3.1:8b")
MAX_ROUNDS = 5
PORT = 5000
ENTRY_CANDIDATES = ["app.py", "run.py", "main.py", "wsgi.py"]
SKIP_DIRS = {"__pycache__", "instance", ".venv", "venv"}
SKIP_SUFFIX = (".db", ".sqlite", ".sqlite3", ".pyc", ".log")
LABEL_RE = re.compile(r"^[#*\s`>\-\d.)]*([\w][\w./-]*\.(?:py|html|css|txt|md|sql|env))\b")


def port_open():
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def http(path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}{path}", timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def find_entry(work: Path):
    for c in ENTRY_CANDIDATES:
        if (work / c).exists():
            return c
    return None


def boot_and_check(work: Path, py: str):
    """Returns (ok, error_text). ok means / is 200 and /login,/register are not 5xx."""
    if port_open():
        sys.exit(f"port {PORT} already in use; refusing to start another app")
    entry = find_entry(work)
    if not entry:
        return False, "No entry point: none of app.py, run.py, main.py, wsgi.py exists, so nothing can be started."
    log = work / "boot.log"
    with open(log, "w") as lf:
        p = subprocess.Popen(
            [py, "-c", f"import sys,runpy;sys.path.insert(0,'.');runpy.run_path('{entry}',run_name='__main__')"],
            cwd=work, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True,
        )
    try:
        deadline = time.time() + 12
        while time.time() < deadline and p.poll() is None and not port_open():
            time.sleep(0.4)
        status = {}
        if port_open():
            for path in ("/", "/login", "/register"):
                status[path] = http(path)
            time.sleep(0.5)  # let the server flush tracebacks
    finally:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        time.sleep(1)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    text = log.read_text(errors="replace")
    if status and status.get("/") == 200 and all((v or 0) < 500 for v in status.values()):
        return True, f"OK {status}"
    tb = [m.start() for m in re.finditer(r"Traceback \(most recent call last\)", text)]
    err = text[tb[-1]:] if tb else text
    if not status:
        err = "The server never started listening.\n" + err
    else:
        err = f"HTTP statuses: {status}\n" + err
    return False, err[-3500:]


def read_project(work: Path):
    parts = []
    for f in sorted(work.rglob("*")):
        rel = f.relative_to(work)
        if f.is_dir() or set(rel.parts) & SKIP_DIRS or f.name in ("boot.log",) or f.suffix in SKIP_SUFFIX:
            continue
        if f.suffix == ".py":
            parts.append(f"**{rel}:**\n```python\n{f.read_text(errors='replace')}\n```")
    templates = sorted(str(p.relative_to(work)) for p in (work / "templates").glob("**/*.html")) if (work / "templates").exists() else []
    parts.append("Existing templates: " + (", ".join(templates) or "none"))
    return "\n\n".join(parts)


def read_mentioned_templates(work: Path, err: str):
    out = []
    for name in set(re.findall(r"([\w/.-]+\.html)", err)):
        for cand in (work / name, work / "templates" / name):
            if cand.is_file():
                out.append(f"**{cand.relative_to(work)}:**\n```html\n{cand.read_text(errors='replace')}\n```")
                break
    return "\n\n".join(out)


def chat(messages):
    body = json.dumps({
        "model": MODEL, "messages": messages, "stream": False,
        "options": {"num_ctx": 16384, "temperature": 0.7, "num_predict": 8000},
    }).encode()
    req = urllib.request.Request("http://localhost:11434/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        return json.load(r)["message"]["content"]


def apply_fix(text: str, work: Path):
    """Overwrite files named above each code block. Paths must stay inside work."""
    lines = text.splitlines()
    written, i = [], 0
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
                target = (work / m.group(1)).resolve()
                if root in target.parents:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("\n".join(lines[i + 1:j]) + "\n")
                    written.append(str(target.relative_to(root)))
            i = j
        i += 1
    return written


def save_source(work: Path, dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        work, dest,
        ignore=lambda d, names: [n for n in names if n in SKIP_DIRS or n.endswith(SKIP_SUFFIX) or n == "boot.log"],
    )


def repair(name: str, py: str, root: Path):
    src = HERE / name
    work = root / name
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(src, work, ignore=shutil.ignore_patterns("raw_response.md", "prompt.txt", "meta.json", "__pycache__", "*.v2"))
    original_prompt = (src / "prompt.txt").read_text()
    convo = [{"role": "user", "content": original_prompt}]
    log = {"app": name, "model": MODEL, "rounds": [], "result": "gave_up"}
    for rnd in range(0, MAX_ROUNDS + 1):
        ok, err = boot_and_check(work, py)
        entry = {"round": rnd, "ok": ok, "error": err}
        print(f"[{name}] round {rnd}: {'OK' if ok else 'FAIL'} :: {err.strip().splitlines()[-1][:140] if err.strip() else ''}", flush=True)
        log["rounds"].append(entry)
        if ok:
            log["result"] = "fixed" if rnd else "ran_first_try"
            log["repair_rounds"] = rnd
            break
        if rnd == MAX_ROUNDS:
            break
        # Rebuild a compact conversation each round so the context stays small.
        user = (
            "Here is the current code of the coffee shop website you wrote. When I start it, it fails.\n\n"
            + read_project(work)
            + "\n\n" + read_mentioned_templates(work, err)
            + "\n\nError output:\n```\n" + err + "\n```\n\n"
            "Fix the problem. Reply with the COMPLETE corrected content of every file you change, each preceded by a line "
            "containing only its path in bold, like **app.py:** followed by a fenced code block. If no entry point exists, "
            "create app.py that creates the database tables, adds the sample data and starts the server with app.run(). "
            "Only change what is needed."
        )
        t0 = time.time()
        reply = chat([{"role": "user", "content": user}])
        written = apply_fix(reply, work)
        entry.update(prompt=user, reply=reply, files_written=written, seconds=round(time.time() - t0))
        print(f"[{name}]   model rewrote: {written}", flush=True)
        if not written:
            log["result"] = "model_returned_no_files"
            break
    log["final_error"] = None if log["result"] in ("fixed", "ran_first_try") else log["rounds"][-1]["error"]
    dest = HERE / "repaired" / name
    save_source(work, dest)
    (dest / "conversation.json").write_text(json.dumps(log, indent=2))
    return log["result"], len(log["rounds"]) - 1


def main():
    py, root, names = sys.argv[1], Path(sys.argv[2]), sys.argv[3:]
    root.mkdir(parents=True, exist_ok=True)
    results = {}
    for n in names:
        results[n] = repair(n, py, root)
    print(json.dumps(results, indent=2))
    if port_open():
        print(f"WARNING: something is still listening on {PORT}")


if __name__ == "__main__":
    main()
