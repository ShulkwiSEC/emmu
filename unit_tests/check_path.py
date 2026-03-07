import os
import sys

# Add local CAI source
local_cai = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "cai", "src"))
sys.path.insert(0, local_cai)

print(f"PYTHONPATH: {sys.path}")
print(f"CWD: {os.getcwd()}")

try:
    import cai

    print(f"cai file: {cai.__file__}")
    from cai.sdk.agents.models.openai_chatcompletions import OpenAIChatCompletionsModel

    print("Import OpenAIChatCompletionsModel success")
    import inspect

    print(f"init signature: {inspect.signature(OpenAIChatCompletionsModel.__init__)}")
except Exception as e:
    print(f"Error: {e}")
    import traceback

    traceback.print_exc()
