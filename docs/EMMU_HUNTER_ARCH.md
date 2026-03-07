# Emmu Hunter Architecture (v3.0)
## "From Scanner to Autonomous Hunter"

### 1. The Core Philosophy
Emmu currently operates as a **Linear Pipeline** (Step A -> Step B -> Step C). This is "Scanner" behavior.
To become a "Hunter," Emmu must become an **Event-Driven Graph**.
*   **Scanner:** "I found a JS file. I am done."
*   **Hunter:** "I found a JS file. Parse it. Found an API endpoint? Queue a BOLA check. Found a secret? Queue a verifier. Found a login page? Queue a brute-force check."

### 2. The Cortex (Event Bus)
The heart of the new system is the `EmmuCortex`. It manages the state of the "Hunt".
*   **Events:** `NEW_ASSET`, `NEW_ENDPOINT`, `NEW_SECRET`, `VULN_CANDIDATE`.
*   **Subscribers:** Specialized Agents listen for events.

### 3. The Hunter Loop (Recursive)
Instead of "Phases," we have "Capabilities."

#### A. The Watchtower (Asset Monitoring)
*   **Input:** Scope (Domains).
*   **Action:** Continuous polling of subdomains and JS assets.
*   **Intelligence:** Calculates **Drift**.
    *   *Alert:* "Target.com updated `main.js`. Diff shows 3 new API endpoints." -> **Triggers `API_ANALYSIS` event.**

#### B. The Neural Parser (Contextual Mapping)
*   **Trigger:** `NEW_ASSET (JS)` or `NEW_ENDPOINT`.
*   **Action:** 
    1.  **Deep Parse:** Use AST (Abstract Syntax Tree) parsing (via `jsluice` or `babel`) instead of Regex to find logic.
    2.  **Semantic Reconstruction:** AI reconstructs the *full* request (Headers, Body, Auth).
    3.  **Graphing:** Links `Endpoint` -> `Parameter` -> `Data Type` (e.g., `user_id` is an Integer).

#### C. The Predator (Autonomous Exploitation)
*   **Trigger:** `VULN_CANDIDATE` (e.g., AI suspects IDOR).
*   **Action:** 
    1.  **Proof of Concept Generation:** AI writes a Python/Curl script.
    2.  **Safe Verification:** Emmu executes the script against the target.
    3.  **Result Analysis:** 
        *   *Success:* **CRITICAL VULNERABILITY LOGGED.**
        *   *Failure:* AI analyzes *why* (WAF? Bad token?) and retries once.

### 4. Implementation Plan
1.  **Phase 1 (The Brain):** Implement `EmmuCortex` (Event Bus) in `core/core/cortex.py`.
2.  **Phase 2 (The Eyes):** Replace `active.py` with `AssetMonitor`.
3.  **Phase 3 (The Fangs):** Create `HunterAgents` that consume Cortex events.

### 5. Why this fixes "0 Results"
*   **Persistence:** The Cortex handles data saving centrally. No more lost JSON.
*   **Depth:** It's recursive. It digs until it hits a wall.
*   **AI:** The AI is used for *decision making* ("What do I do with this 403?"), not just summarizing.
