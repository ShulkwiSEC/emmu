#!/usr/bin/env python3
from playwright.sync_api import sync_playwright, TimeoutError
import sys
import os
import requests
import random
import time

BASE_URL = "https://apkdownloader.pages.dev/"


def is_main_apk(filename: str) -> bool:
    filename = filename.lower()

    if not filename.endswith(".apk"):
        return False

    blacklist = ["config.", "split", "base-master", "lib"]
    return not any(x in filename for x in blacklist)


def download_file(url, output_path):
    with requests.get(url, stream=True) as r:
        r.raise_for_status()
        total = int(r.headers.get("content-length", 0))
        downloaded = 0

        with open(output_path, "wb") as f:
            for chunk in r.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)

                    if total:
                        percent = int(downloaded * 100 / total)
                        print(f"\r[*] Downloading... {percent}% ", end="")

    print("\n[+] Download complete:", output_path)


def human_mouse_move(page, start_x=100, start_y=100, end_x=500, end_y=500):
    steps = random.randint(15, 30)
    for i in range(steps):
        x = start_x + (end_x - start_x) * (i / steps) + random.randint(-3, 3)
        y = start_y + (end_y - start_y) * (i / steps) + random.randint(-3, 3)
        page.mouse.move(x, y)
        time.sleep(random.uniform(0.01, 0.05))

def main(package):
    output_dir = os.path.join("output", package)
    os.makedirs(output_dir, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"]
        )

        context = browser.new_context(
                 viewport={
                            "width": random.randint(1200, 1600),
                            "height": random.randint(700, 1000)
                        },
                 user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
  
              )
        page = context.new_page()
        page.wait_for_load_state("domcontentloaded")
        print("[*] Opening site...")
        page.goto(BASE_URL, wait_until="domcontentloaded")
        human_mouse_move(page, 200, 200, 800, 600)
        page.mouse.wheel(0, random.randint(300, 800))
        time.sleep(random.uniform(1, 3))
        print("[*] Setting package...")
        page.fill("#package", package)

        print("[*] Generating download link...")
        page.click("#genlink")

        try:
            page.wait_for_selector("#ld-spinner", state="hidden", timeout=60000)
        except TimeoutError:
            pass

        print("[*] Waiting for APK links...")
        page.wait_for_selector("#apkslist .apk_files_item a", timeout=90000)

        links = page.query_selector_all("#apkslist .apk_files_item a")

        main_apk_found = False

        for link in links:
            url = link.get_attribute("href")
            name = link.query_selector(".der_name").inner_text().strip()

            if is_main_apk(name):
                main_apk_found = True
                output_path = os.path.join(output_dir, name)

                print(f"\n[+] Main APK Found: {name}")
                print("[*] Downloading...")

                download_file(url, output_path)
                break

        if not main_apk_found:
            print("[!] No main APK found.")

        browser.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 emmuapk.py <package>")
        sys.exit(1)

    main(sys.argv[1])
