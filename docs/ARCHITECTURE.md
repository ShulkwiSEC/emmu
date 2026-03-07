# emmu Architecture

The `emmu` bridge is a high-performance Python middleware built on FastAPI. It acts as the intelligent orchestration layer between messaging platforms and the Specialist Cyber AI (CAI) engine, designed for persistence and rapid iteration.

### 🗼 Lifecycle Management
The `EmmuManager` governs the system's entire lifecycle. It initializes external security tools via MCP and manages the base reasoning agents. The system treats specialists as ephemeral, domain-specific resources created on demand by the `AgentFactory`.

### 🧭 Specialist Routing
The `SpecialistRouter` provides zero-latency query classification. It performs keyword and semantic analysis to select the most qualified specialist from a library of 50+ personas. This ensures that every task is handled by a domain expert, from binary exploitation to OSINT.

### 🎯 Parallel Missions
Technical workloads are offloaded to a non-blocking `MissionManager`. This allows the bridge to remain responsive while specialists work in the background. Each mission follows a strict workflow: routing, generation, anti-hallucination review, and finally, delivery.

### 📝 Technical Dissemination
Successes are automatically recorded as professional technical writeups. The system uses a specialized dissemination portal to present validated findings with high-fidelity formatting, including math, diagrams, and code snippets.

### 📁 Structure
The project is organized into `core/` for logic, `agents/` for specialist personas, `utils/` for platform services, and `templates/` for automated mission workflows. Dynamic data is stored in a centralized `workspace/` for operational consistency.

## 🛠️ Data Flow

1.  **Request**: User sends text/files to the `/event` endpoint.
2.  **Contextualization**: `FileHandler` localizes attachments and creates a workspace index.
3.  **Routing**: `SpecialistRouter` selects the optimal specialist.
4.  **Generation**: The specialist generates a proposed solution.
5.  **Verification**: The `emmu-reviewer` vets the proposal.
6.  **Refinement**: If rejected, the specialist refines the output based on Reviewer feedback.
7.  **Delivery**: Final validated response is returned to the user.

## 📁 Directory Structure

```text
/
├── run.py          # Server Entry point
├── core/           # Logic, Manager, Router
├── agents/         # Specialist Library & Factory
├── utils/          # File & Env Utilities
├── templates/      # Mission Workflows
├── workspace/      # Dynamic agent working dir
└── docs/           # Documentation
```
