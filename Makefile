.PHONY: setup build up up-local-llm up-ctf-sandbox down logs shell test build-ctf-sandbox

# Copy example config into place on first run. Never overwrites existing files.
setup:
	@[ -f .env ] || cp .env.example .env
	@[ -f mcp.json ] || cp mcp.json.example mcp.json
	@chmod +x scripts/*.sh
	@echo "Setup complete. Edit .env (EMMU_UI_PASSWORD is required) and mcp.json, then run 'make up'."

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
