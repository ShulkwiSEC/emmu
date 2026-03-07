import requests

try:
    url = "http://127.0.0.1:8765/event"
    payload = {"text": "ping", "source": "final_verify"}
    r = requests.post(url, json=payload, timeout=10)
    print(f"Status: {r.status_code}")
    print(f"Response: {r.json()}")
except Exception as e:
    print(f"Error: {e}")
