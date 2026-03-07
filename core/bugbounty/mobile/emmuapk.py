"""
APK Downloader Utility - Ported from scripts/emmuapk.py
Downloads APKs from apkdownloader.pages.dev using Playwright.
"""

import os
import random
import time
import requests
import traceback
from playwright.sync_api import sync_playwright, TimeoutError

BASE_URL = "https://apkdownloader.pages.dev/"

def is_main_apk(filename: str) -> bool:
    filename = filename.lower()
    if not filename.endswith(".apk"):
        return False
    blacklist = ["config.", "split", "base-master", "lib"]
    return not any(x in filename for x in blacklist)

def _download_file(url, output_path, log_callback=None):
    if log_callback: log_callback(f"[*] Downloading binary from {url}...")
    try:
        with requests.get(url, stream=True, timeout=30) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length", 0))
            downloaded = 0
            with open(output_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)
        if log_callback: log_callback(f"[+] Download complete: {output_path}")
        return True
    except Exception as e:
        if log_callback: log_callback(f"❌ Download error: {str(e)}")
        return False

def _human_mouse_move(page, start_x=100, start_y=100, end_x=500, end_y=500):
    steps = random.randint(15, 30)
    for i in range(steps):
        x = start_x + (end_x - start_x) * (i / steps) + random.randint(-3, 3)
        y = start_y + (end_y - start_y) * (i / steps) + random.randint(-3, 3)
        page.mouse.move(x, y)
        time.sleep(random.uniform(0.01, 0.05))

def download_package(package, log_callback=None):
    """
    Downloads the main APK for a given package name.
    Returns the path to the downloaded APK or None.
    """
    output_dir = os.path.join(os.getcwd(), "output", package)
    os.makedirs(output_dir, exist_ok=True)

    if log_callback: log_callback(f"[*] Initializing browser for {package}...")

    try:
        with sync_playwright() as p:
            if log_callback: log_callback("[*] Launching Chromium...")
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled", "--no-sandbox"]
            )

            context = browser.new_context(
                viewport={
                    "width": random.randint(1200, 1600),
                    "height": random.randint(700, 1000)
                },
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            )
            page = context.new_page()
            
            if log_callback: log_callback("[*] Navigating to apkdownloader.pages.dev...")
            page.goto(BASE_URL, wait_until="domcontentloaded", timeout=60000)
            
            # Mimic human activity to bypass basic bot detection
            _human_mouse_move(page, 200, 200, 800, 600)
            page.mouse.wheel(0, random.randint(300, 800))
            time.sleep(random.uniform(1, 2))
            
            if log_callback: log_callback(f"[*] Entering package ID: {package}")
            page.fill("#package", package)
            page.click("#genlink")

            if log_callback: log_callback("[*] Generating download link (waiting for spinner)...")
            try:
                page.wait_for_selector("#ld-spinner", state="hidden", timeout=60000)
            except TimeoutError:
                if log_callback: log_callback("[!] Generator spinner timed out, checking for links anyway...")

            if log_callback: log_callback("[*] Searching for download buttons...")
            try:
                page.wait_for_selector("#apkslist .apk_files_item a", timeout=90000)
            except TimeoutError:
                if log_callback: log_callback("❌ Timeout waiting for links. The site might be blocking us or the package is invalid.")
                # Capture screenshot for debugging if possible
                try:
                    page.screenshot(path=os.path.join(output_dir, "error_screenshot.png"))
                    if log_callback: log_callback(f"[!] Error screenshot saved to {output_dir}/error_screenshot.png")
                except: pass
                browser.close()
                return None

            links = page.query_selector_all("#apkslist .apk_files_item a")
            apk_path = None

            for link in links:
                url = link.get_attribute("href")
                name_el = link.query_selector(".der_name")
                if not name_el: continue
                name = name_el.inner_text().strip()

                if is_main_apk(name):
                    if log_callback: log_callback(f"[+] Main APK Found: {name}")
                    apk_path = os.path.join(output_dir, name)
                    if _download_file(url, apk_path, log_callback):
                        break
                    else:
                        apk_path = None # reset if download failed

            browser.close()
            return apk_path
    except Exception as e:
        if log_callback: 
            log_callback(f"❌ Critical error in download logic: {str(e)}")
            log_callback(traceback.format_exc())
        return None
