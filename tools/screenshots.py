"""
Capture the web panel screenshots used in the README.

    pip install playwright pillow     # uses an installed Edge/Chrome, no browser download needed
    python tools/screenshots.py --url http://127.0.0.1:8090 --out images/v2

Expects a running server (ideally seeded with tools/seed_demo.py and with a
few real clients connected so the live widgets have data). Pillow is only
needed for the accent-theme collage and the animated overview GIF.

Shots: banner, login, overview, palette, sessions, traffic, users, firewall,
activity, portal, themes, gif   (select a subset with --only a,b,c)
"""
import argparse
import io
import os
import pathlib
import time

from playwright.sync_api import sync_playwright

REPO = pathlib.Path(__file__).resolve().parent.parent
VIEWPORT = {"width": 1600, "height": 1000}
ACCENTS = ("aurora", "matrix", "sunset", "glacier")


def login(page, base: str, username: str, password: str) -> None:
    page.goto(base + "/login")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")


def shot(page, out: str, name: str, full_page: bool = False, settle: float = 1.2) -> str:
    """
    Save one screenshot. Full-page shots grow the viewport to the document
    height instead of stitching, so the fixed sidebar and background cover
    the whole image.
    """
    time.sleep(settle)
    path = os.path.join(out, name + ".png")
    if full_page:
        for _ in range(3):
            height = page.evaluate("() => Math.ceil(document.documentElement.scrollHeight)")
            if height <= page.viewport_size["height"]:
                break
            page.set_viewport_size({"width": VIEWPORT["width"], "height": height})
            time.sleep(1.0)
    page.screenshot(path=path)
    page.set_viewport_size(VIEWPORT)
    print("saved", path)
    return path


def render_banner(browser, out: str) -> None:
    """README header, drawn by docs/assets/banner.html with the panel's own fonts."""
    page = browser.new_page(viewport={"width": 1600, "height": 500}, device_scale_factor=1)
    page.goto((REPO / "docs" / "assets" / "banner.html").as_uri())
    page.wait_for_selector("#banner[data-ready='1']")
    page.evaluate("document.fonts.ready.then(() => true)")
    time.sleep(0.6)
    path = os.path.join(out, "banner.png")
    page.locator("#banner").screenshot(path=path)
    print("saved", path)
    page.close()


def top_of_overview(page) -> dict:
    """Clip covering the KPI tiles and the tunnel-core / throughput row."""
    kpis = page.locator("section.grid.kpis").bounding_box()
    hero = page.locator("section.grid.hero").bounding_box()
    pad = 14
    left = min(kpis["x"], hero["x"]) - pad
    top = kpis["y"] - pad
    right = max(kpis["x"] + kpis["width"], hero["x"] + hero["width"]) + pad
    bottom = hero["y"] + hero["height"] + pad
    return {"x": left, "y": top, "width": right - left, "height": bottom - top}


def accent_collage(page, base: str, out: str) -> None:
    """The overview in all four accent themes, as one 2x2 image."""
    from PIL import Image

    tiles = []
    try:
        for accent in ACCENTS:
            page.goto(base + "/admin/overview")
            page.evaluate("name => localStorage.setItem('aurora-accent', name)", accent)
            page.reload()
            time.sleep(7)
            png = page.screenshot(clip=top_of_overview(page))
            tiles.append(Image.open(io.BytesIO(png)).convert("RGB"))
    finally:
        page.evaluate("() => localStorage.setItem('aurora-accent', 'aurora')")

    tile_width = 800
    scaled = [tile.resize((tile_width, round(tile.height * tile_width / tile.width)), Image.LANCZOS) for tile in tiles]
    tile_height = scaled[0].height
    gap = 12
    collage = Image.new("RGB", (2 * tile_width + gap, 2 * tile_height + gap), (2, 4, 10))
    for index, tile in enumerate(scaled):
        collage.paste(tile, ((index % 2) * (tile_width + gap), (index // 2) * (tile_height + gap)))
    path = os.path.join(out, "themes.png")
    collage.save(path, optimize=True)
    print("saved", path)


def overview_gif(page, base: str, out: str, frames: int = 60, step_ms: int = 70, width: int = 900) -> None:
    """
    A few seconds of the live overview (tunnel core, KPIs, throughput chart) as a GIF.
    The page runs on Playwright's fake clock and is advanced step_ms per frame, so the
    animation is smooth no matter how long each screenshot takes.
    """
    from datetime import datetime, timedelta

    from PIL import Image

    page.clock.install()
    page.goto(base + "/admin/overview")
    time.sleep(10)  # time flows normally here: live data and two minutes of chart history arrive
    page_now = page.evaluate("() => Date.now()") / 1000.0
    page.clock.pause_at(datetime.fromtimestamp(page_now) + timedelta(milliseconds=50))
    clip = top_of_overview(page)
    captured = []
    for _ in range(frames):
        page.clock.run_for(step_ms)
        time.sleep(0.03)  # let a pending /api/live response land and paint
        captured.append(Image.open(io.BytesIO(page.screenshot(clip=clip))).convert("RGB"))

    height = round(captured[0].height * width / captured[0].width)
    resized = [frame.resize((width, height), Image.LANCZOS) for frame in captured]
    samples = resized[:: max(1, len(resized) // 4)][:4]
    sheet = Image.new("RGB", (width, height * len(samples)))
    for index, frame in enumerate(samples):
        sheet.paste(frame, (0, index * height))
    palette = sheet.quantize(colors=255, method=Image.Quantize.MEDIANCUT)
    quantized = [frame.quantize(palette=palette, dither=Image.Dither.NONE) for frame in resized]
    path = os.path.join(out, "overview-live.gif")
    quantized[0].save(path, save_all=True, append_images=quantized[1:], duration=step_ms, loop=0, optimize=True)
    print("saved", path, f"({os.path.getsize(path) / 1e6:.1f} MB, {len(quantized)} frames)")
    page.clock.resume()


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
        if want("banner"):
            render_banner(browser, args.out)
        if wanted and wanted <= {"banner"}:
            browser.close()
            return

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
        if want("gif"):
            overview_gif(page, args.url, args.out)
        if want("themes"):
            accent_collage(page, args.url, args.out)
        if want("palette"):
            page.goto(args.url + "/admin/overview")
            time.sleep(3)
            page.keyboard.press("Control+k")
            page.wait_for_selector("#palette.show [data-palette-input]")
            time.sleep(0.4)
            page.keyboard.type("fire", delay=90)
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
