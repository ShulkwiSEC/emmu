# Extending the Bug Bounty Scanner

The `emmu` scanner is designed with a dynamic registry system. You can add new vulnerability checks or reconnaissance steps without touching the core orchestration logic.

## Adding a New Analysis Step (Phase 3)

All deep analysis logic lives in `core/bugbounty/web/scanner/steps/deep.py`. To add a new step:

### 1. Define your Function
Create an `async` function that follows the standard scanner signature:

```python
async def step_my_new_probe(ctx: ScanContext, batch: List[str], tm):
    """
    ctx: Contains domain and workspace paths
    batch: A list of URLs (endpoints) found in the current batch
    tm: TargetManager for logging and saving findings
    """
```

### 2. Register the Step
Apply the `@register_step("unique_id")` decorator. The ID you provide here will automatically appear in the Frontend UI.

```python
@register_step("sql_injection_probe")
async def step_sqli(ctx: ScanContext, batch: List[str], tm):
    # Logic goes here
    pass
```

### 3. Log and Save Results
Use the `tm` (TargetManager) to store your discoveries:

*   **General Finding:** `tm.add_finding(ctx.target_id, {"name": "...", "description": "...", "severity": "high"})`
*   **Secret/Leak:** `tm.add_secret(ctx.target_id, "Found API Key in ...")`
*   **Terminal Log:** `tm.append_log(ctx.target_id, "Checking for SQLi...")`

---

## Best Practices

### Performance & Concurrency
If your step makes many network requests, use a `Semaphore` to prevent overwhelming the target or your local network:

```python
sem = asyncio.Semaphore(15) # Max 15 concurrent requests
async def _probe(url):
    async with sem:
        # fetch url...
```

### Protocol Awareness
Always filter the `batch` input to ensure you are working with valid URLs:
```python
valid_urls = [u for u in batch if u.startswith("http")]
```

### Tool Wrapping
If you want to wrap a CLI tool (e.g., `nmap`, `ffuf`), use the shared `_run` and `_build_cmd` helpers to ensure it runs correctly inside the Kali WSL environment:

```python
cmd = _build_cmd(["mytool", "-u", url], ctx)
output = await _run(cmd, ctx, tm)
```

## How it Renders
1.  **Dashboard:** Your new step will appear as a node in the "Kill Chain" diagram.
2.  **Configuration:** It will appear as a checkbox in the "Advanced Configuration" menu when adding a new target.
3.  **Real-time Tracking:** The scanner will update the status label to show your step's name while it is executing.
