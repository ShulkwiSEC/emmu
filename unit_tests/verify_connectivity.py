import socket

import requests


def test_ollama_v1():
    print("Checking Ollama /v1 endpoint inside Kali...")
    try:
        # We need to run this command in the shell to use the same networking environment
        # But here we can just check if ports are open as a baseline.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        result = s.connect_ex(("127.0.0.1", 11434))
        if result == 0:
            print("✅ Port 11434 is open.")
        else:
            print("❌ Port 11434 is CLOSED.")
        s.close()
    except Exception as e:
        print(f"❌ Error checking port: {e}")


def test_bridge_event():
    print("\nTesting emmu bridge /event endpoint...")
    url = "http://127.0.0.1:8765/event"
    payload = {"text": "ping", "source": "unit_test"}
    try:
        response = requests.post(url, json=payload, timeout=5)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json().get('ok')}")
        if response.status_code == 200:
            print("✅ Bridge /event is reachable.")
        else:
            print("❌ Bridge /event returned error.")
    except Exception as e:
        print(f"❌ Could not reach bridge: {e}")


if __name__ == "__main__":
    test_ollama_v1()
    test_bridge_event()
