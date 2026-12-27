"""Drive every screen in a real Chromium against a running app.

    python -m scripts.browser_test BASE_URL SHOTS_DIR
Needs: playwright, ALLOW_SIGNUP=1 and INSECURE_COOKIES=1 on the server. CHROMIUM=path optional.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import pyotp
from playwright.sync_api import sync_playwright

from experiments.settlement_evidence.core import ProviderSimulator

BASE, SHOTS = sys.argv[1], Path(sys.argv[2])
SHOTS.mkdir(parents=True, exist_ok=True)
TMP = Path(tempfile.mkdtemp())
PASSWORD = secrets.token_urlsafe(18)
RUN = uuid.uuid4().hex[:6]
OWNER = f"owner-{RUN}@example.test"
RESULTS, PROBLEMS = [], []


def check(name, condition):
    RESULTS.append((name, bool(condition)))
    print("PASS" if condition else "FAIL", name, flush=True)


def watch(page):
    page.on("pageerror", lambda e: PROBLEMS.append(f"script error: {e}"))
    page.on("response", lambda r: r.status >= 500 and r.status != 502 and PROBLEMS.append(f"{r.status} {r.url}"))
    page.set_default_timeout(8000)


def shot(page, name):
    page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def press(page, name, scope=None):
    with page.expect_navigation():
        (scope or page).get_by_role("button", name=name, exact=True).first.click()


def text(page):
    return page.inner_text("body")


def form(page, button):
    return page.locator("form", has=page.get_by_role("button", name=button, exact=True)).first


def sign_in(page, email, password, code=""):
    page.goto(f"{BASE}/login")
    f = form(page, "Sign in")
    f.locator("[name=email]").fill(email)
    f.locator("[name=password]").fill(password)
    f.locator("[name=code]").fill(code)
    press(page, "Sign in", f)


def main():
    with sync_playwright() as p:
        options = {"args": ["--no-sandbox"]}
        if os.environ.get("CHROMIUM"):
            options = {"executable_path": os.environ["CHROMIUM"], "args": ["--no-sandbox", "--no-zygote"]}
        browser = p.chromium.launch(**options)
        context = browser.new_context(accept_downloads=True, viewport={"width": 1200, "height": 800})
        page = context.new_page()
        watch(page)

        page.goto(f"{BASE}/ui")
        check("signed-out visitor is sent to sign in", page.url.endswith("/login"))
        shot(page, "01-sign-in")
        f = form(page, "Create")
        f.locator("[name=organisation]").fill("SYNTHETIC Browser Test")
        f.locator("[name=email]").fill(OWNER)
        f.locator("[name=password]").fill(PASSWORD)
        press(page, "Create", f)
        check("organisation can be created", page.url.endswith("/ui"))
        press(page, "Sign out")
        sign_in(page, OWNER, "wrong-password-123")
        check("wrong password shows an error", "wrong email, password or code" in text(page))
        sign_in(page, OWNER, PASSWORD)
        check("sign in works", "Operations" in text(page))

        page.goto(f"{BASE}/ui/connectors")
        bank = ProviderSimulator.create("synthetic-bank")
        f = form(page, "Add")
        f.locator("[name=name]").fill(bank.provider_id)
        f.locator("[name=role]").select_option("bank")
        f.locator("[name=operator]").fill("bank-co")
        f.locator("[name=public_key]").fill("not-a-key")
        press(page, "Add", f)
        check("bad public key shows an error", "64 hex" in text(page))
        f = form(page, "Add")
        f.locator("[name=name]").fill(bank.provider_id)
        f.locator("[name=role]").select_option("bank")
        f.locator("[name=operator]").fill("bank-co")
        f.locator("[name=public_key]").fill(bank.public_key_bytes.hex())
        press(page, "Add", f)
        bank.key_id = json.loads(page.inner_text("pre"))["id"]
        check("signing connector added", bank.provider_id in text(page))
        for name, auth in (("statement", "csv"), ("psp-hook", "hmac")):
            f = form(page, "Add")
            f.locator("[name=name]").fill(name)
            f.locator("[name=operator]").fill(name)
            f.locator("[name=role]").select_option("bank" if auth == "csv" else "provider")
            f.locator("[name=authentication]").select_option(auth)
            press(page, "Add", f)
        check("HMAC secret shown once", "webhook_secret" in text(page))
        page.goto(f"{BASE}/ui/connectors")
        check("secret not shown again", "webhook_secret" not in text(page))
        row = page.locator("tr", has_text="psp-hook")
        press(page, "Rotate", row)
        check("HMAC secret can be rotated", "webhook_secret" in text(page))
        shot(page, "02-connectors")

        page.goto(f"{BASE}/ui")
        references = [f"SYN-{RUN}-payout", f"SYN-{RUN}-conflict"]
        ids = []
        for reference in references:
            page.goto(f"{BASE}/ui")
            f = form(page, "Create operation")
            f.locator("[name=reference]").fill(reference)
            f.locator("[name=amount_minor]").fill("250000")
            f.locator("[name=currency]").fill("inr")
            press(page, "Create operation", f)
            ids.append(page.url.rsplit("/", 1)[1])
        check("operations created on screen", len(set(ids)) == 2 and "UNKNOWN" in text(page))
        page.goto(f"{BASE}/ui")
        f = form(page, "Create operation")
        f.locator("[name=reference]").fill(references[0])
        f.locator("[name=amount_minor]").fill("1")
        f.locator("[name=currency]").fill("INR")
        press(page, "Create operation", f)
        check("reused reference shows a readable error",
              "already used" in text(page) and "Back to operations" in text(page))

        def upload(rows):
            page.goto(f"{BASE}/ui/connectors")
            path = TMP / "statement.csv"
            path.write_text("event_id,reference,status,amount_minor,currency,occurred_at\n" + rows)
            row = page.locator("tr", has_text="statement")
            row.locator("input[type=file]").set_input_files(str(path))
            press(page, "Import", row)

        upload("".join(f"r{i}-{RUN},missing-{i},settled,1,INR,2026-12-27T00:00:00Z\n" for i in range(400)))
        check("large CSV (over 16 KB) is accepted for processing", "no operation with that reference" in text(page))
        upload(f"c1-{RUN},{references[0]},settled,250000,INR,2026-12-27T00:00:00Z\n")
        check("CSV import reports the row", '"accepted": true' in text(page))
        page.goto(f"{BASE}/ui/operations/{ids[0]}")
        check("uploaded statement cannot confirm", "UNKNOWN" in text(page) and "E0" in text(page))

        for index, amount in ((0, 250000), (1, 999)):
            receipt = bank.sign_event({
                "schema_version": 1, "provider_id": bank.provider_id, "provider_event_id": f"b{index}-{RUN}",
                "payment_reference": references[index], "event_type": "payment.settled",
                "amount_minor": amount, "currency": "INR", "occurred_at": "2026-12-27T00:00:00Z",
                "source_sequence": 1, "transaction_reference": None})
            httpx.post(f"{BASE}/v1/webhooks/{bank.key_id}", json=receipt).raise_for_status()
        page.goto(f"{BASE}/ui/operations/{ids[0]}")
        check("signed bank event confirms", "CONFIRMED" in text(page))
        page.locator("summary").last.click()
        check("evidence expands to show hash and signature", '"signature"' in text(page) and '"prev_hash"' in text(page))
        shot(page, "03-operation-timeline")

        page.goto(f"{BASE}/ui/exceptions")
        shot(page, "04-exception-centre")
        page.get_by_role("link", name=references[1]).click()
        f = form(page, "Save")
        f.locator("[name=state]").select_option("resolved")
        press(page, "Save", f)
        check("closing without a note is refused", "note is required" in text(page))
        f = form(page, "Save")
        f.locator("[name=state]").select_option("investigating")
        f.locator("[name=assignee]").fill(OWNER)
        f.locator("[name=note]").fill("SYNTHETIC: asked the bank")
        press(page, "Save", f)
        check("exception assigned and under investigation",
              "investigating" in text(page) and "asked the bank" in text(page))
        f = form(page, "Save")
        f.locator("[name=state]").select_option("resolved")
        f.locator("[name=note]").fill("SYNTHETIC: amount confirmed wrong")
        press(page, "Save", f)
        check("exception resolved with history", "State: resolved" in text(page))
        shot(page, "05-exception-detail")
        page.goto(f"{BASE}/ui/exceptions?state=resolved")
        check("state filter works", references[1] in text(page))

        page.goto(f"{BASE}/ui/admin")
        press(page, "Create checkpoint now")
        check("checkpoint is witnessed", "witnessed" in text(page) and "not witnessed" not in text(page))
        f = form(page, "Save new version")
        f.locator("[name=sla]").fill("60")
        press(page, "Save new version", f)
        check("policy version saved", "Verification policy v2" in text(page))
        press(page, "Create API key")
        check("API key shown once", "api_key" in text(page))
        press(page, "Revoke")
        check("API key revoked", "revoked" in text(page))
        users = {}
        for role in ("admin", "operator", "auditor", "viewer"):
            users[role] = f"{role}-{RUN}@example.test"
            f = form(page, "Add user")
            f.locator("[name=email]").fill(users[role])
            f.locator("[name=password]").fill(PASSWORD)
            f.locator("[name=role]").select_option(role)
            press(page, "Add user", f)
        check("users added", all(u in text(page) for u in users.values()))
        shot(page, "06-administration")

        page.goto(f"{BASE}/ui/operations/{ids[0]}")
        for button, name in (("Download proof bundle", "bundle.json"), ("Download trust file", "trust.json")):
            with page.expect_download() as download:
                page.get_by_role("button", name=button).click()
            download.value.save_as(str(TMP / name))
        check("bundle and trust file download", (TMP / "bundle.json").stat().st_size > 500)

        def offline(name):
            return subprocess.run([sys.executable, "-m", "shadowchain.verify", str(TMP / name),
                                   str(TMP / "trust.json")], capture_output=True).returncode

        check("offline verifier accepts the download", offline("bundle.json") == 0)
        bad = json.loads((TMP / "bundle.json").read_text())
        bad["operation"]["amount_minor"] = 1
        (TMP / "tampered.json").write_text(json.dumps(bad))
        check("offline verifier rejects a tampered copy", offline("tampered.json") == 1)
        for name, expected, label in (("bundle.json", "total_records", "upload verifies a good bundle"),
                                      ("tampered.json", "Not valid", "upload rejects a tampered bundle")):
            page.goto(f"{BASE}/ui/verify")
            page.locator("input[type=file]").set_input_files(str(TMP / name))
            press(page, "Verify")
            check(label, expected in text(page))
        shot(page, "07-verify-proof")

        # permissions, one fresh browser context per role
        for role, email in users.items():
            other = browser.new_context()
            q = other.new_page()
            watch(q)
            sign_in(q, email, PASSWORD)
            q.goto(f"{BASE}/ui")
            can_create = q.get_by_role("button", name="Create operation").count() == 1
            check(f"{role}: create operation {'shown' if role in ('admin', 'operator') else 'hidden'}",
                  can_create == (role in ("admin", "operator")))
            q.goto(f"{BASE}/ui/operations/{ids[0]}")
            can_export = q.get_by_role("button", name="Download proof bundle").count() == 1
            check(f"{role}: export {'shown' if role in ('admin', 'auditor') else 'hidden'}",
                  can_export == (role in ("admin", "auditor")))
            response = q.goto(f"{BASE}/ui/admin")
            check(f"{role}: administration {'allowed' if role == 'admin' else 'refused'}",
                  response.status == (200 if role == "admin" else 403))
            q.goto(f"{BASE}/ui/connectors")
            check(f"{role}: connector management {'shown' if role == 'admin' else 'hidden'}",
                  (q.get_by_role("button", name="Revoke").count() > 0) == (role == "admin"))
            other.close()

        # a second organisation sees nothing of the first
        other = browser.new_context()
        q = other.new_page()
        watch(q)
        q.goto(f"{BASE}/login")
        f = form(q, "Create")
        f.locator("[name=organisation]").fill("SYNTHETIC Other")
        f.locator("[name=email]").fill(f"other-{RUN}@example.test")
        f.locator("[name=password]").fill(PASSWORD)
        press(q, "Create", f)
        check("other tenant sees no operations", all(r not in text(q) for r in references))
        check("other tenant cannot open the operation", q.goto(f"{BASE}/ui/operations/{ids[0]}").status == 404)
        other.close()

        # MFA and recovery
        page.goto(f"{BASE}/ui/account")
        press(page, "Set up MFA")
        secret = re.search(r"^[A-Z2-7]{32}$", page.inner_text("pre"), re.M)[0]
        totp = pyotp.TOTP(secret)
        f = form(page, "Confirm code")
        f.locator("[name=code]").fill("000000")
        press(page, "Confirm code", f)
        check("wrong MFA code refused", "wrong code" in text(page))
        f = form(page, "Confirm code")
        f.locator("[name=code]").fill(totp.now())
        press(page, "Confirm code", f)
        check("MFA turned on", "MFA is on" in text(page))
        press(page, "Sign out")
        sign_in(page, OWNER, PASSWORD)
        check("password alone no longer signs in", "/login" in page.url)
        sign_in(page, OWNER, PASSWORD, totp.at(int(time.time()) + 30))
        check("password and code sign in", page.url.endswith("/ui"))

        page.goto(f"{BASE}/ui/admin")
        row = page.locator("tr", has_text=users["viewer"])
        press(page, "Recovery code", row)
        code = json.loads(page.inner_text("pre"))["reset_code"]
        row = page.locator("tr", has_text=users["operator"])
        press(page, "Disable", row)
        check("user disabled", "disabled" in page.locator("tr", has_text=users["operator"]).first.inner_text())
        press(page, "Sign out")
        sign_in(page, users["operator"], PASSWORD)
        check("disabled user cannot sign in", "/login" in page.url)
        f = form(page, "Reset password")
        f.locator("[name=code]").fill(code)
        f.locator("[name=password]").fill("replacement-password-9")
        press(page, "Reset password", f)
        check("recovery code resets the password", "Password changed" in text(page))
        sign_in(page, users["viewer"], "replacement-password-9")
        check("new password works", page.url.endswith("/ui"))

        page.set_viewport_size({"width": 390, "height": 800})
        page.goto(f"{BASE}/ui/operations/{ids[0]}")
        check("no sideways scrolling on a phone width",
              page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
        shot(page, "08-phone-width")
        browser.close()

    check("no server errors or script errors", not PROBLEMS)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", *PROBLEMS, sep="\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
