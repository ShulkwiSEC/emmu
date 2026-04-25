# Running emmu

## Launcher modes

`run.py` is the main entry point.

```bash
python run.py
python run.py --prompt "hello"
python run.py --server
python run.py --web
```

## Mode summary

| Command | What starts |
| --- | --- |
| `python run.py` | Interactive CLI chat |
| `python run.py --prompt "..."` | One-shot CLI execution |
| `python run.py --server` | API server only |
| `python run.py --web` | API server in a background thread plus the Flask/Web UI |

## Useful flags

| Flag | Purpose |
| --- | --- |
| `--host` | API bind host |
| `--port` | API port |
| `--ui-port` | Web UI port when `--web` is used |
| `--allow-agent` | Restrict CLI execution to a specific internal agent |
| `--allow-bridge` | Restrict CLI execution to a specific bridge |
| `--history-limit` | CLI conversation context depth |
| `--bridge-first` | Prefer bridges before internal agents |
| `--verbose-debug` | More detailed logs |

## Operator flow

```mermaid
flowchart LR
    A[python run.py] --> B{Mode}
    B -->|CLI| C[Interactive operator loop]
    B -->|Server| D[FastAPI service]
    B -->|Web| E[FastAPI thread]
    E --> F[Flask UI on ui-port]
    F --> G[Dashboard, settings, targets, docs]
```

## CLI notes

The README highlights several operator commands:

```text
/help
/status
/model
/web start
/web status
/web stop
```

## Web mode

When you run `python run.py --web`:

- the API server uses `LISTEN_PORT` by default
- the Flask UI defaults to port `5000`
- the public landing page is available at `/`
- the protected UI starts at `/login`
- the public docs are available at `/docs/`

## Logging

The launcher configures:

- `emmu.log`
- `cai.log`
- `thoughts.log`

under `emmu_logs/`.

## Recommended first session

1. Start `python run.py --web`
2. Open `/login`
3. Review Settings and add provider keys or local agent profiles
4. Review MCP status
5. Launch a target, emmuOEC campaign, or CTF event
