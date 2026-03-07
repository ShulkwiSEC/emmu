# 🪶 emmu — Autonomous Cyber AI Bridge

<p align="center">
  <img src="images/emmu.png" alt="emmu Logo" width="300">
</p>

**emmu** (Enhanced MCP Utilities) is a premium, high-performance automation bridge for **Cybersecurity AI (CAI)**. It transforms the Deepmind CAI engine into a modular, production-ready automation stack designed for rapid red teaming, autonomous bug bounty hunting, and mission execution.

---

## 🚀 Overview

emmu is your private, autonomous AI cybersecurity workforce. It features a non-blocking **Synchronous Orchestrator** architecture that acts as an intelligent router, instantly identifying the right specialist for any technical task.

### 🧠 Specialist Orchestration
With a library of over **50 specialized agents**, emmu dynamically routes technical queries to domain experts in:
*   **Web Exploitation** (SQLi, XSS, SSRF, BOLA)
*   **Mobile Security** (Android/APK Static & Dynamic Analysis)
*   **Binary Reverse Engineering** (Ghidra & AI-assisted decompilation)
*   **Cloud Infrastructure** (AWS/Azure/GCP exposure audits)
*   **OSINT & Reconnaissance** (Subdomain enumeration, tech stacking)

### 📝 System Control & Writeups
Management is handled through a sleek **Web UI** featuring a live System Control dashboard. Validated wins are automatically formatted into professional technical writeups, ready for dissemination.

---

## 🎥 Showcase

### ⚡ Autonomous Mission Execution
![emmu Running](vedios/emmu_running.mp4)

### 🏆 Solving Challenges & Generating Writeups
![emmu Solve & Writeup](vedios/emmu_writed_writeup_once_solved_challange_#dice25.webm)

---

## 🛠️ Quick Start

### 1. Installation
Ensure you have **Python 3.11+** installed. WSL2 is highly recommended for Linux-based security tools.

```bash
git clone https://github.com/your-repo/emmu.git
cd emmu
pip install -r requirements.txt
pip install -e ./cai
```

### 2. Configuration
Copy the example environment file and add your API keys:
```bash
cp .env.example .env
# Edit .env and add your OPENROUTER_API_KEY, GROQ_API_KEY, or GEMINI_API_KEY
```

### 3. Launch
Launch the bridge with the management interface enabled:
```bash
python run.py --web
```
The dashboard will be available at `http://localhost:5000`.

---

## 🏗️ Architecture

The engine features a **Non-blocking Synchronous Orchestrator**. It manages AI agents internally without exposing verbose background mechanics, ensuring a clean and efficient workflow.

*   **Core Engine**: Powered by CAI (Cybersecurity AI).
*   **Modular Tools**: Integrated with `subfinder`, `katana`, `nuclei`, `ghidra`, and more.
*   **Anti-Hallucination**: Every output is vetted by a reviewer loop to ensure technical soundness.
*   **Multi-Platform**: Designed to work seamlessly across Windows (WSL2), Linux, and Docker.

---

## 🛡️ Security & Privacy
emmu is designed for professional security research. It respects your privacy by keeping all mission data and technical logs within your local workspace (`/workspace`).

---

<p align="center">
  <i>Redefining the boundary between human intuition and AI-driven security automation.</i>
</p>
