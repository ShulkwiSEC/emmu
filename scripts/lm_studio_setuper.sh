curl -fsSL https://lmstudio.ai/install.sh | bash

# First unload the current model
lms unload --all

# Reload with larger context
lms load deepseek/deepseek-r1-0528-qwen3-8b --context-length 8192 --gpu max