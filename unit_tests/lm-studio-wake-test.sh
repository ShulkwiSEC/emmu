curl http://localhost:25553/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "deepseek/deepseek-r1-0528-qwen3-8b",
    "messages": [{"role":"user","content":"say hi"}]
  }'