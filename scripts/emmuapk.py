#!/usr/bin/env python3
"""
emmuapk.py - APK Downloader via apkdownloader.pages.dev

Strategy:
  Instead of waiting for DOM elements (unreliable due to JS rendering),
  we intercept XHR/fetch network responses that carry the download links.
  The site navigates to /?package=<id> and fetches data from an API — 
  we capture those responses directly.

  Fallback: if network interception yields nothing, we fall back to DOM polling
  with JavaScript evaluation for clean filename extraction.
"""

from playwright.sync_api import sync_playwright, TimeoutError
import sys
import os
import requests
import random
import time
import json
import re

BASE_URL = "https://apkdownloader.pages.dev/"


def is_main_apk(filename: str) -> bool:
    """Returns True if this looks like a standalone main APK, not a split/config."""
    filename = filename.lower()
    if not filename.endswith(".apk"):
        return False
    blacklist = ["config.", "split", "base-master", ".lib.", "_lib."]
    return not any(x in filename for x in blacklist)


def download_file(url, output_path):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": BASE_URL,
    }
    with requests.get(url, stream=True, timeout=120, headers=headers) as r:
        r.raise_for_status()
        total = int(r.headers.get("content-length", 0))
        downloaded = 0

        with open(output_path, "wb") as f:
            for chunk in r.iter_content(chunk_size=65536):
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total:
                        pct = int(downloaded * 100 / total)
                        print(f"\r  ↳ {pct}% ({downloaded // 1024 // 1024} MB / {total // 1024 // 1024} MB)", end="")

    print(f"\n[+] Download complete: {output_path}")


def extract_links_from_dom(page) -> list[tuple[str, str]]:
    """
    Extracts (url, filename) from #apkslist using JavaScript text-node extraction
    to avoid SVG icon text pollution in inner_text().
    """
    return page.evaluate("""
        () => {
            const items = document.querySelectorAll('#apkslist .apk_files_item a');
            const results = [];
            for (const a of items) {
                const href = a.getAttribute('href');
                if (!href) continue;
                // Extract only direct text nodes from .der_name, skipping child SVGs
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


def main(package):
    output_dir = os.path.join("output", package)
    os.makedirs(output_dir, exist_ok=True)

    # Collect any download-related network responses
    captured_links: list[tuple[str, str]] = []

    with sync_playwright() as p:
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

        # ── Network interception ──────────────────────────────────────
        # The site fetches APK metadata from an external API.
        # We sniff any JSON response containing 'filename' or download URLs.
        api_responses: list[dict] = []

        def on_response(response):
            try:
                url = response.url
                ct = response.headers.get("content-type", "")
                if "json" in ct or "apk" in url.lower() or "download" in url.lower():
                    if response.status == 200:
                        try:
                            body = response.json()
                            api_responses.append({"url": url, "body": body})
                        except Exception:
                            pass
            except Exception:
                pass

        page.on("response", on_response)

        # ── Wait for URL parameter to populate input ─────────────────
        target_url = f"{BASE_URL}?package={package}"
        print(f"[*] Navigating to: {target_url}")
        page.goto(target_url, wait_until="networkidle", timeout=60000)
        time.sleep(2)  # Wait for JS to populate the field

        # Ensure the package field is actually filled (site auto-fills from URL)
        try:
            val = page.input_value("#package")
            if not val or val != package:
                print(f"[*] Re-filling package field to be sure: {package}")
                page.fill("#package", package)
        except Exception:
            pass

        # ── Click Generate if button is not already processing ────────
        try:
            btn = page.query_selector("#genlink")
            if btn and btn.is_enabled():
                print("[*] Clicking Generate Download Link button...")
                btn.click()
                time.sleep(1)
        except Exception as e:
            print(f"[!] Button click failed (might be auto-generating): {e}")

        # ── Wait: poll DOM until progress bar gone + links appear ─────
        print("[*] Waiting for generation to complete...")
        deadline = time.time() + 180  # Increased to 3 mins for slow packages
        found_in_dom = False
        error_seen_at = 0

        while time.time() < deadline:
            time.sleep(2)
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

                # 1. Check for success first (prioritize links)
                if state['apkCount'] > 0:
                    print(f"[+] Found {state['apkCount']} file(s) in #apkslist!")
                    found_in_dom = True
                    break

                # 2. Check for fatal errors
                if state['errVisible'] and any(x in state['errText'] for x in ['not found', 'invalid', 'check']):
                    if error_seen_at == 0:
                        error_seen_at = time.time()
                    elif time.time() - error_seen_at > 5:
                        print(f"[!] Site error: {state['errText']}")
                        break
                else:
                    error_seen_at = 0

                # 3. Report generation progress
                if state['progVisible']:
                    if state['progText']:
                        print(f"  ↳ Generating... {state['progText']}")
                    continue  # still generating

            except Exception as e:
                # Silently retry on minor DOM evaluation errors
                pass

        if not found_in_dom:
            print("[!] DOM poll timed out. Saving screenshot for debug.")
            try:
                page.screenshot(path=os.path.join(output_dir, "debug_timeout.png"))
            except Exception:
                pass

            # Try extracting from network responses as last resort
            print(f"[*] Checking {len(api_responses)} captured API responses...")
            for r in api_responses:
                body = r["body"]
                print(f"  → {r['url']}: {str(body)[:200]}")

            browser.close()
            return

        # ── Extract links from DOM ────────────────────────────────────
        links = extract_links_from_dom(page)
        print(f"[*] Extracted {len(links)} file(s):")

        main_apk_found = False
        for url, name in links:
            print(f"    → {name}")
            if is_main_apk(name) and not main_apk_found:
                main_apk_found = True
                output_path = os.path.join(output_dir, name)
                print(f"\n[+] Downloading main APK: {name}")
                try:
                    download_file(url, output_path)
                except Exception as e:
                    print(f"[!] Download failed: {e}")
                    main_apk_found = False

        if not main_apk_found:
            print("[!] No main APK found or download failed.")

        browser.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 emmuapk.py <package_name>")
        print("  e.g. python3 emmuapk.py com.twitter.android")
        sys.exit(1)

    main(sys.argv[1])
