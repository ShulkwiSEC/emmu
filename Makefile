.PHONY: setup skills build up up-local-llm up-ctf-sandbox down logs shell test build-ctf-sandbox

SKILLS_CLI_VERSION := 1.5.21
SHARED_SKILLS := $(shell ls skills | grep -v '^emmu-pro-')

# Copy example config into place on first run. Never overwrites existing files.
setup:
	@[ -f .env ] || cp .env.example .env
	@[ -f mcp.json ] || cp mcp.json.example mcp.json
	@chmod +x scripts/*.sh
	@echo "Setup complete. Edit .env (EMMU_UI_PASSWORD is required) and mcp.json, then run 'make skills' and 'make up'."

# Installs this repo's skills/ (project-level, via skills.sh - https://skills.sh)
# into whichever bridge CLIs are configured: Claude Code, Codex, Gemini CLI.
# Requires Node.js/npx on the host. Safe to re-run; it never touches ~/.
skills:
	@command -v npx >/dev/null 2>&1 || { echo "npx (Node.js) is required. Install Node.js, then re-run 'make skills'."; exit 1; }
	npx skills@$(SKILLS_CLI_VERSION) add . $(foreach s,$(SHARED_SKILLS),--skill $(s)) -a claude-code -a codex -a gemini-cli -y
	npx skills@$(SKILLS_CLI_VERSION) add . --skill emmu-pro-claude -a claude-code -y
	npx skills@$(SKILLS_CLI_VERSION) add . --skill emmu-pro-codex -a codex -y
	npx skills@$(SKILLS_CLI_VERSION) add . --skill emmu-pro-gemini-cli -a gemini-cli -y

build:
	docker compose build

# Cloud-LLM users (OpenRouter/Groq/OpenAI/Gemini/etc via .env): just the app.
up:
	docker compose up --build -d

# Also start a local Ollama model server + phi3:mini puller.
up-local-llm:
	docker compose --profile local-llm up --build -d

# Also mount the host Docker socket so the CTF sandbox feature can spin up
# its sandbox container. See docker-compose.ctf-sandbox.yml for the tradeoff.
up-ctf-sandbox:
	docker compose -f docker-compose.yml -f docker-compose.ctf-sandbox.yml up --build -d

# Also share your host's existing claude/codex/gemini CLI logins with the
# container, so the bridges use those subscriptions instead of an API key.
# Log in with each CLI on the host first - see docker-compose.bridge-auth.yml.
up-bridge-auth:
	docker compose -f docker-compose.yml -f docker-compose.bridge-auth.yml up --build -d

# Live frontend editing: bind-mounts templates/ and static/ so Jinja
# auto-reload (already enabled in core/ui.py) picks up host-side edits
# instantly - no rebuild, no restart.
up-dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d

down:
	docker compose --profile local-llm down

logs:
	docker compose logs -f emmu

shell:
	docker compose exec emmu bash

test:
	docker compose exec emmu uv run python -m unittest discover -s unit_tests

# Build the CTF challenge-solving sandbox image used by core/ctf/manager.py.
build-ctf-sandbox:
	docker build -f sandbox/Dockerfile.sandbox -t emmu-ctf-sandbox .
