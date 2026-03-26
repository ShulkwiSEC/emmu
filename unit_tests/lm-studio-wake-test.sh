curl http://localhost:25553/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "qwen/qwen3-4b",
    "messages": [{"role":"user","content":"say hi"}]
  }'