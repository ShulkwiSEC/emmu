"""
APK Downloader Utility - EMMU Bug Bounty Mobile Module
Source: mirrors scripts/emmuapk.py

Strategy:
  Navigate directly to /?package=<id> (the real URL scheme), then poll the DOM
  using page.evaluate() every 2 seconds instead of relying on unreliable
  wait_for_selector(). JS-based text-node extraction avoids SVG icon pollution
  in .der_name filenames. Network responses are captured as a debug fallback.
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
    blacklist = ["config.", "split", "base-master", ".lib.", "_lib."]
    return not any(x in filename for x in blacklist)


def _extract_links_from_dom(page) -> list:
    """
    Returns a list of [url, filename] pairs extracted via JavaScript,
    reading only direct text nodes of .der_name to avoid SVG icon pollution.
    """
    return page.evaluate("""
        () => {
            const items = document.querySelectorAll('#apkslist .apk_files_item a');
            const results = [];
            for (const a of items) {
                const href = a.getAttribute('href');
                if (!href) continue;
                const nameEl = a.querySelector('.der_name');
                let name = '';
                if (nameEl) {
                    for (const node of nameEl.childNodes) {
                        if (node.nodeType === 3) name += node.textContent;
                    }
                }
                name = name.trim();
                if (name) results.push([href, name]);
            }
            return results;
        }
    """)


def _download_file(url, output_path, log_callback=None):
    if log_callback:
        log_callback(f"[*] Downloading: {url}")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": BASE_URL,
    }
    try:
        with requests.get(url, stream=True, timeout=120, headers=headers) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length", 0))
            downloaded = 0
            with open(output_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=65536):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)
                        if log_callback and total:
                            pct = int(downloaded * 100 / total)
                            log_callback(f"  ↳ {pct}% ({downloaded // 1024 // 1024} MB / {total // 1024 // 1024} MB)")
        if log_callback:
            log_callback(f"[+] Download complete: {output_path}")
        return True
    except Exception as e:
        if log_callback:
            log_callback(f"❌ Download error: {str(e)}")
        return False


def download_package(package, log_callback=None):
    """
    Downloads the main APK for a given package name.
    Returns the path to the downloaded APK or None on failure.
    """
    output_dir = os.path.join(os.getcwd(), "output", package)
    os.makedirs(output_dir, exist_ok=True)

    if log_callback:
        log_callback(f"[*] Starting APK download for: {package}")

    try:
        with sync_playwright() as p:
            if log_callback:
                log_callback("[*] Launching Chromium...")
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ]
            )
            context = browser.new_context(
                viewport={"width": random.randint(1200, 1600), "height": random.randint(700, 1000)},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            )
            page = context.new_page()

            # Capture API responses as debug fallback
            api_responses = []
            def on_response(response):
                try:
                    ct = response.headers.get("content-type", "")
                    if "json" in ct and response.status == 200:
                        try:
                            api_responses.append({"url": response.url, "body": response.json()})
                        except Exception:
                            pass
                except Exception:
                    pass
            page.on("response", on_response)

            # Navigate directly to package URL (the real mechanism)
            target_url = f"{BASE_URL}?package={package}"
            if log_callback:
                log_callback(f"[*] Navigating to: {target_url}")
            
            # Using wait_until=networkidle for more stable initial load
            page.goto(target_url, wait_until="networkidle", timeout=60000)
            time.sleep(2)

            # Re-verify/force package value
            try:
                curr_val = page.input_value("#package")
                if not curr_val or curr_val != package:
                    if log_callback: log_callback(f"[*] Re-inputting package ID: {package}")
                    page.fill("#package", package)
            except Exception:
                pass

            # Click Generate if the button is ready
            try:
                btn = page.query_selector("#genlink")
                if btn and btn.is_enabled():
                    if log_callback:
                        log_callback("[*] Clicking Generate Download Link...")
                    btn.click()
                    time.sleep(1)
            except Exception as e:
                if log_callback:
                    log_callback(f"[!] Button click skipped: {e}")

            # Poll DOM for results — every 2 seconds for up to 180 seconds
            if log_callback:
                log_callback("[*] Waiting for generation to complete...")
            deadline = time.time() + 180
            found_in_dom = False
            error_seen_at = 0

            while time.time() < deadline:
                time.sleep(1.5)
                try:
                    state = page.evaluate("""
                        () => {
                            const prog = document.getElementById('progress-container');
                            const progVisible = prog && (prog.offsetParent !== null || prog.style.display !== 'none');
                            const apks = document.querySelectorAll('#apkslist .apk_files_item a');
                            const errEl = document.getElementById('error-message');
                            const errVisible = errEl && (errEl.offsetParent !== null || errEl.style.display !== 'none');
                            const errText = errEl ? errEl.innerText.toLowerCase() : '';
                            const pBar = document.getElementById('progress-bar');
                            const pText = pBar ? pBar.innerText.trim() : '';

                            return {
                                progVisible: progVisible,
                                progText: pText,
                                apkCount: apks.length,
                                errVisible: errVisible,
                                errText: errText
                            };
                        }
                    """)

                    # 1. Success check (prioritize actual links)
                    if state['apkCount'] > 0:
                        if log_callback:
                            log_callback(f"[+] Found {state['apkCount']} file(s) in #apkslist!")
                        found_in_dom = True
                        break

                    # 2. Error check (persistence validation)
                    if state['errVisible'] and any(x in state['errText'] for x in ['not found', 'invalid', 'check']):
                        if error_seen_at == 0:
                            error_seen_at = time.time()
                        elif time.time() - error_seen_at > 5:
                            if log_callback: log_callback(f"[!] Site error: {state['errText']}")
                            break
                        continue
                    else:
                        error_seen_at = 0

                    if state['progVisible']:
                        if log_callback and state['progText']:
                            log_callback(f"  ↳ Generating... {state['progText']}")
                        continue  # still generating

                except Exception:
                    pass

            if not found_in_dom:
                if log_callback:
                    log_callback("❌ Timed out waiting for APK list. Saving debug screenshot...")
                try:
                    ss = os.path.join(output_dir, "debug_timeout.png")
                    page.screenshot(path=ss)
                    if log_callback:
                        log_callback(f"[!] Screenshot: {ss}")
                except Exception:
                    pass
                browser.close()
                return None

            # Extract links via JS (avoids SVG text pollution)
            links = _extract_links_from_dom(page)
            if log_callback:
                log_callback(f"[*] Extracted {len(links)} file(s):")

            apk_path = None
            for url, name in links:
                if log_callback:
                    log_callback(f"    → {name}")
                if is_main_apk(name) and apk_path is None:
                    if log_callback:
                        log_callback(f"[+] Main APK identified: {name}")
                    candidate_path = os.path.join(output_dir, name)
                    if _download_file(url, candidate_path, log_callback):
                        apk_path = candidate_path

            if not apk_path and log_callback:
                log_callback("[!] No main APK found or all downloads failed.")

            browser.close()
            return apk_path

    except Exception as e:
        if log_callback:
            log_callback(f"❌ Critical error: {str(e)}")
            log_callback(traceback.format_exc())
        return None
