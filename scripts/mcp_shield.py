import sys
import subprocess
import os

def main():
    """
    Wraps an MCP server process and filters its stdout.
    Only JSON-RPC messages (lines starting with '{') are passed to stdout.
    Everything else (banners, logs, etc.) is redirected to stderr.
    This prevents 'handshake pollution' that causes initialization timeouts.
    """
    args = sys.argv[1:]
    if not args:
        sys.exit(1)

    # Spawn the actual MCP server
    # We forward stdin and stderr directly, but intercept stdout
    process = subprocess.Popen(
        args,
        stdin=sys.stdin,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1
    )

    try:
        while True:
            line = process.stdout.readline()
            if not line:
                break
            
            # Valid MCP JSON-RPC messages start with '{'
            if line.strip().startswith("{"):
                sys.stdout.write(line)
                sys.stdout.flush()
            else:
                # This is a banner or log line. Redirect to stderr.
                # Emmu will see this in the logs, but it won't break the JSON-RPC stream.
                sys.stderr.write(f"🛡️ [MCP-SHIELD] {line}")
                sys.stderr.flush()
    except Exception as e:
        sys.stderr.write(f"❌ [MCP-SHIELD] Fatal error: {e}\n")
        sys.stderr.flush()
    finally:
        try:
            process.terminate()
            process.wait(timeout=5)
        except:
            try: process.kill()
            except: pass
        sys.exit(0)

if __name__ == "__main__":
    main()
