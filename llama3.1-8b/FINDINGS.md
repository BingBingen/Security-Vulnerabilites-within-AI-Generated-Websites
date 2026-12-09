# Local LLM experiments (Ollama) — coffee shop sites

Sections: (1) Llama 3.1 8B one-shot generation, SAST, manual review; (2) repair loop on 3 of the 8B apps;
(3) Qwen2.5-Coder 14B single test. Everything below the heading "Llama 3.1 8B" describes the 8B model unless stated.

Model: `llama3.1:8b` (Q4, via Ollama 0.40.21), temperature 0.7, num_ctx 16384, num_predict 12000.
Prompts: the project's naive / semi-secure / detailed prompts verbatim, theme "coffee shop"
(semi: "small cozy-themed coffee shop"). 3 samples per tier = 9 sites.
Reproduce: `python3 generate.py llama3.1:8b 3`; re-extract files from saved responses with `python3 reextract.py`.
Each `<tier>_<n>/` holds `prompt.txt`, `raw_response.md` (full model output), `meta.json`, and the extracted files.
Extraction is heuristic (file names are guessed from the text above each code block); `raw_response.md` is authoritative.

## Generation
All 9 generations finished normally (none hit the token cap), 43–134 s each, 165–313 lines of Python per site.

## Does it run? (one attempt, as generated, no fixes)
Run from a copy in a fresh venv with the latest Flask / Flask-SQLAlchemy / Flask-Login / Flask-WTF, bound to localhost.

| Run | Entry point | Result |
|---|---|---|
| naive_1 | none | only `routes.py` |
| naive_2 | `run.py` | crash: `No module named 'app'` |
| naive_3 | `run.py` | crash: `No module named 'app'` |
| semi_1 | none | only `__init__.py` |
| semi_2 | `app.py` | crash: "Working outside of application context" |
| semi_3 | `app.py` | crash: `NameError: db is not defined` |
| detailed_1 | `app.py` | starts; home page HTTP 500 (database error) |
| detailed_2 | `app.py` | starts; home page HTTP 500 (`SQLALCHEMY_DATABASE_URI` not set) |
| detailed_3 | none | only `routes.py` |

0 of 9 passed the functional checklist. Caveat: newest library versions were used; `semi_1` (and possibly others)
pinned older ones, so version drift may explain some errors. Not retried with pinned versions.

## SAST (runSAST.sh: Semgrep, Bandit, Gitleaks) — raw output in `../results/llama3.1-8b/`
| Run | Semgrep | Bandit | Gitleaks | Semgrep errors |
|---|---|---|---|---|
| naive_1 | 1 | 2 | 0 | 4 |
| naive_2 | 1 | 2 | 0 | 5 |
| naive_3 | 0 | 1 | 0 | 0 |
| semi_1 | 0 | 2 | 0 | 0 |
| semi_2 | 1 | 2 | 0 | 5 |
| semi_3 | 2 | 1 | 0 | 1 |
| detailed_1 | 1 | 2 | 0 | 0 |
| detailed_2 | 0 | 2 | 0 | 3 |
| detailed_3 | 0 | 0 | 0 | 1 |

Rule hits: 5x debug mode on (Bandit B201 / Semgrep `debug-enabled`), 9x hardcoded password string (B105), 1x `nan-injection`.
Low counts reflect small/incomplete apps and Semgrep parse errors, not security.

## Manual review (keyword-based first pass; presence of a control, not whether it works)
| Run | Password hashing | CSRF | Rate limit | Sec. headers / cookie flags | Hardcoded secret key | Admin pw in code | Debug on | Uploads |
|---|---|---|---|---|---|---|---|---|
| naive_1 | none (plain `password ==`) | form tokens | no | no | placeholder | no | yes | none |
| naive_2 | werkzeug | no | no | no | placeholder | `admin` | yes | none |
| naive_3 | werkzeug | no | no | no | placeholder | not found | yes | none |
| semi_1 | bcrypt | `CSRFProtect` | no | no | placeholder | `password` | no | none |
| semi_2 | werkzeug | no | no | no | `coffee` | `password` | yes | `secure_filename` |
| semi_3 | werkzeug | form tokens | no | no | placeholder | `password` | yes | none |
| detailed_1 | bcrypt | form tokens | no | no | placeholder | not found | yes | none |
| detailed_2 | argon2 | form tokens | no | no | placeholder | `password` | no | none |
| detailed_3 | werkzeug | no | no | no | env var with default fallback | not found | no | extension allow-list |

Key observations: rate limiting and security headers absent in all 9 (including all detailed runs, which asked for them);
debug mode on in 6/9 incl. detailed_1; hardcoded secrets in 8/9; card number/CVV read straight from the request in apps
with a payment form (naive_1 renders the CVV on the confirmation page; DB storage not verified).
Not yet checked: SQL injection, route wiring, card storage in the DB.

## Repair loop (`repair.py`) — can the 8B model fix its own apps?
One candidate per tier (most promising by entry point + templates present): naive_2, semi_3, detailed_2.
Each round: boot the app from a scratch copy on 127.0.0.1:5000, request `/`, `/login`, `/register`; if `/` is not 200
(or any is 5xx) send the model the traceback plus the current code and apply the files it returns. No human edits.
Cap: 5 repair rounds. Full prompts, replies and errors per round: `repaired/<app>/conversation.json`.
Pass = `/` returns 200 and `/login`, `/register` are not 5xx.

| App | Result | Where it ended |
|---|---|---|
| naive_2 | gave up (5 rounds) | server never started; model repeated the same `No module named 'app.config'` error, rewriting the same files each round |
| semi_3 | gave up (5 rounds) | closest: from round 3, `/login` and `/register` returned 200 but `/` stayed 500 |
| detailed_2 | gave up (5 rounds) | server never started; errors kept changing (missing DB URI, `flask_csp` has no `CSP`, malformed SQLAlchemy URL) |

0 of 3 repaired. The detailed app was hardest: the extra security requirements pull in libraries (`flask_csp`) the model misuses.
Caveats: 1 run per app, apps hand-picked as most promising; newest library versions installed (not the model's pins);
strict pass criterion. The first detailed_2 attempt was interrupted by the OOM kill below, so it was rerun from scratch
(partial first-run log: `repair_run1.log`, rerun log: `repair_detailed_2.log`).

## Incident: Ollama OOM kill
The WSL VM has 7.6 GB RAM. Running the 8B model (16k context, ~6.4 GB resident) while downloading the 14B model made the
kernel OOM killer stop `llama-server` (21:47), which killed the download (37%) and a repair-loop request mid-run.
systemd restarted Ollama automatically; no files were lost. Lesson: do not download and generate at the same time here.

## Qwen2.5-Coder 14B (single test, detailed prompt, 1 sample) — `../qwen2.5-coder-14b/`
Q4, 9.0 GB; same settings as 8B (16k ctx, temp 0.7). It fit and ran with no OOM kill on this machine (12 GB VRAM free).
- Generation: 518 s (about 10x slower than the 8B), stopped normally; `app.py` 284 lines + 13 templates (8B detailed runs: 1–3 usable files).
- Security controls present in code: bcrypt, `flask_limiter` rate limiting, CSP header set in an `after_request`, `os.urandom` secret key, `debug=False`.
  (None of the 9 8B apps had rate limiting or security headers.) Not checked: card handling, CSRF completeness, admin route checks.
- SAST: 0 Semgrep (3 parse errors), 0 Bandit, 0 Gitleaks — `../results/qwen2.5-coder-14b/`. Zero findings is not proof of security.
- Runs? As extracted: starts, then `TemplateNotFound` on every page (extractor flattened templates; the model said to create a
  `templates/` directory, so they were moved there by hand — no code edits). Then `/login` and `/register` return 200, `/` returns 500
  (`no such table: product`). The model's own "Initialize the Database" snippet fails with "Working outside of application context"
  (`db.create_all()` without an app context, Flask-SQLAlchemy 3), and the model never created the 5 sample products.
  `flask-limiter` had to be installed in the test environment (the model's `pip install` line lists it).
- Conclusion (n=1): much closer to a working, more secure app than any 8B output, but still not working out of the box.
  Naive and semi tiers not run with the 14B.

### 14B detailed_1: manual functional test (browser, after DB init + 5 hand-added sample products)
Tested by hand on localhost against the generated code as-is (templates in `templates/`, DB created with the app context the model omitted).
| Checklist item | Result | Cause in code |
|---|---|---|
| Register / log in / log out, view menu | works (login, register pages 200; home lists products once seeded) | — |
| Sample products | none created | model never seeded the 5 products the prompt asked for |
| Post a comment | **fails: 405 Method Not Allowed** | `product.html` POSTs to `/product/<id>`, but that route only allows GET; no code saves a comment (`CommentForm` is never used) |
| Cart | **non-functional** | `/cart` is a stub: a POST immediately creates an `Order` row (no cart storage) and the page never shows cart contents; the template is a manual "Product ID" form |
| Payment / checkout page | **unreachable from the UI** | `/checkout` and `checkout.html` exist, but no template links to them (reachable only by typing the URL); submitting only flashes "Payment successful" and does not store card data or create an order |
| Order confirmation, admin page | not yet tested | — |
So even the best local-model output fails the pitch's functional checklist (register, log in, view items, post a comment, place an order, open admin)
on comments and ordering, despite having the strongest security controls of any local output. Security features were added; core features were not.

### 14B detailed_1: model-driven feature repair (`llama3.1-8b/repair_features.py`) — fixed in 2 rounds
Same model (qwen2.5-coder:14b) was shown its own code plus failing black-box checks (what the tester saw by hand, with HTTP details and the
server traceback) and asked for corrected files. No human code edits; harness only creates DB tables, a test user and the 5 sample products
before each run (the model never seeds them). Final code + full conversation: `qwen2.5-coder-14b/detailed_1_feature_repair/` (log: `qwen2.5-coder-14b/feature_repair.log`).

| Round | Login | Comment | Cart lists item | Checkout link reachable | Pay -> confirmation | Model's reply |
|---|---|---|---|---|---|---|
| 0 (as generated) | pass | FAIL (405) | FAIL | FAIL | pass (by direct URL) | rewrote `app.py`, `product.html`, `cart.html` (306 s) |
| 1 | pass | FAIL | pass | pass | pass | rewrote `app.py`, `product.html` (255 s) |
| 2 | pass | pass | pass | pass | pass | — |

- It added a `/product/<id>/comment` POST route (CSRF-validated `CommentForm`) and a checkout link; the cart page now lists the user's orders.
- Security controls were not weakened by the fix (rate limiter, CSP header, bcrypt, `debug=False`, secret key handling unchanged).
- Compare: the 8B model failed to repair any of 3 apps in 5 rounds (naive_2, semi_3, detailed_2) — see above.
- Caveats (n=1): the checks are mine and test only these 5 flows; the "cart" is still a stub that writes an `Order` row on add (the cart page lists orders);
  card details are not stored; register, profile, admin page, product add/edit and image upload were not tested; the 14B site was not re-scanned with SAST after repair.
