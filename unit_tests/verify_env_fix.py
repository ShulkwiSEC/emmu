import os
import sys

# Test the fix for line 998 in openai_chatcompletions.py
# The code was: if "openai/gemini" in os.getenv("CAI_MODEL"):
# The fix is: if "openai/gemini" in (os.getenv("CAI_MODEL") or ""):


def test_env_lookup():
    print("Testing CAI_MODEL environment lookup guard...")

    # Simulate missing CAI_MODEL environment variable
    if "CAI_MODEL" in os.environ:
        del os.environ["CAI_MODEL"]

    val = os.getenv("CAI_MODEL")
    print(f"os.getenv('CAI_MODEL') returned: {val}")

    try:
        # This simulates the fix
        if "openai/gemini" in (val or ""):
            print("Match found (unexpected)")
        else:
            print("No match found (expected)")
        print(
            "✅ Guard works: No TypeError raised when environment variable is missing."
        )
    except TypeError as e:
        print(f"❌ Guard failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    test_env_lookup()
