"""
Capture the web panel screenshots used in the README.

    pip install playwright            # uses an installed Edge/Chrome, no browser download needed
    python tools/screenshots.py --url http://127.0.0.1:8090 --out images/v2

Expects a running server (ideally seeded with tools/seed_demo.py and with a
few real clients connected so the live widgets have data).
"""
import argparse
import os
import time

from playwright.sync_api import sync_playwright

VIEWPORT = {"width": 1600, "height": 1000}


def login(page, base: str, username: str, password: str) -> None:
    page.goto(base + "/login")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")


def shot(page, out: str, name: str, full_page: bool = False, settle: float = 1.2) -> str:
    time.sleep(settle)
    path = os.path.join(out, name + ".png")
    page.screenshot(path=path, full_page=full_page)
    print("saved", path)
    return path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8090")
    parser.add_argument("--out", default="images/v2")
    parser.add_argument("--admin", default="admin:ChangeMeAdmin123")
    parser.add_argument("--member", default="alice:alice-pass")
    parser.add_argument("--channel", default="msedge", help="installed browser to drive: msedge or chrome")
    parser.add_argument("--only", default="", help="comma-separated subset of shots")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    wanted = set(filter(None, args.only.split(",")))

    def want(name):
        return not wanted or name in wanted

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=args.channel)
        context = browser.new_context(viewport=VIEWPORT, device_scale_factor=1, color_scheme="dark")
        page = context.new_page()

        if want("login"):
            page.goto(args.url + "/login")
            shot(page, args.out, "login", settle=4.5)

        admin_user, admin_password = args.admin.split(":", 1)
        login(page, args.url, admin_user, admin_password)

        if want("overview"):
            page.goto(args.url + "/admin/overview")
            shot(page, args.out, "overview", settle=9)
            shot(page, args.out, "overview-full", full_page=True, settle=1)
        if want("palette"):
            page.goto(args.url + "/admin/overview")
            time.sleep(3)
            page.keyboard.press("Control+k")
            page.keyboard.type("fire")
            shot(page, args.out, "command-palette", settle=0.8)
            page.keyboard.press("Escape")
        if want("sessions"):
            page.goto(args.url + "/admin/sessions")
            shot(page, args.out, "sessions", full_page=True, settle=5)
        if want("traffic"):
            page.goto(args.url + "/admin/traffic")
            shot(page, args.out, "traffic", settle=3)
        if want("users"):
            page.goto(args.url + "/admin/users")
            shot(page, args.out, "users", full_page=True, settle=2)
            page.click('[data-user-card][data-search^="alice"] [data-drawer-open]')
            shot(page, args.out, "user-drawer", settle=1.2)
        if want("firewall"):
            page.goto(args.url + "/admin/firewall")
            page.select_option("[data-tracer] select[name=user_id]", label="bob")
            page.fill("[data-tracer] input[name=dest]", "10.20.30.40")
            page.fill("[data-tracer] input[name=port]", "22")
            page.click("[data-tracer] button[type=submit]")
            shot(page, args.out, "firewall-tracer", full_page=True, settle=4)
        if want("activity"):
            page.goto(args.url + "/admin/activity")
            shot(page, args.out, "activity", settle=2)
        if want("portal"):
            context.clear_cookies()
            member_user, member_password = args.member.split(":", 1)
            login(page, args.url, member_user, member_password)
            page.goto(args.url + "/portal")
            shot(page, args.out, "portal", full_page=True, settle=4)
        browser.close()


if __name__ == "__main__":
    main()
