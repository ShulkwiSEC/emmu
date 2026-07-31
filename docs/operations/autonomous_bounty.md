# Autonomous Bug Bounty Pipelines

Bug Bounty requires scale, speed, and continuous monitoring. Emmu provides a fully autonomous pipeline (`core/bugbounty/pipeline.py`) designed to interface seamlessly with the Target Manager and Web UI.

> [!NOTE]
> **The Problem:** Manual bounty hunting requires managing dozens of terminal windows running `nmap`, `ffuf`, and `nuclei`, followed by manual triage of thousands of false positives.
> 
> **The Solution:** Emmu's Bug Bounty mode wraps these tools into an automated pipeline, utilizing the AI purely for triage, logic validation, and exploit generation, while leaving the heavy lifting to native binaries.

---

## 1. The Dual Pipeline System

Emmu separates its logic into two specialized pipelines:

### A. The Web Pipeline (`core/bugbounty/web/`)
Designed for standard domain targets.
1. **Recon Phase:** The pipeline automatically triggers MCP tools or local scripts (`subfinder`, `httpx`, `waybackurls`).
2. **Fingerprinting Phase:** The AI analyzes the `httpx` output to determine the tech stack (e.g., "This is a Next.js app with a GraphQL backend").
3. **Attack Phase:** Emmu spins up the `graphql_expert` and `react_expert` specialists to probe for specific vulnerabilities.

### B. The Mobile Pipeline (`core/bugbounty/mobile/`)
Designed for APK and iOS analysis.
1. **Static Phase:** The pipeline triggers `jadx` or `apktool` via MCP.
2. **Analysis Phase:** The AI parses the `AndroidManifest.xml` for exported activities and scans the `strings.xml` for hardcoded AWS or Firebase keys.
3. **Dynamic Phase:** Using the `mobile_adb_command` tool, the AI can install the app on a directly attached ADB device and trigger specific intents to test for Local Privilege Escalation (LPE).

---

## 2. Tracking with `ai_session.py`

Throughout the pipeline, the AI is not just firing exploits into the void. It maintains an active session via `ai_session.py`.

Every time a specialist confirms a vulnerability, it logs it into the session database. This session tracks:
- Target Domain/APK.
- Vulnerability Type (CWE).
- Severity (Critical, High, Medium, Low).
- Reproducible Proof of Concept (PoC).

---

## 3. Automated Report Generation (`report_store.py`)

The ultimate goal of Bug Bounty is the report. 
Once the pipeline concludes, or when you request it via the UI, Emmu utilizes `report_store.py` to compile the findings.

The AI takes the raw technical data from `ai_session.py` and translates it into a professional, HackerOne-compliant Markdown report. This includes:
- Executive Summary.
- Step-by-step reproduction instructions.
- Impact analysis.
- Suggested remediation.

This report is instantly accessible via the Web Dashboard, ready to be copied and pasted into the bounty platform.
