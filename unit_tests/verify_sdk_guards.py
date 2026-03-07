import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

# Add the local CAI source to path before anything else
local_cai = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "cai", "src"))
sys.path.insert(0, local_cai)

from openai.types.chat import ChatCompletion

from cai.sdk.agents.items import ModelResponse
from cai.sdk.agents.model_settings import ModelSettings
from cai.sdk.agents.models.openai_chatcompletions import OpenAIChatCompletionsModel
from cai.sdk.agents.usage import Usage


class TestSDKGuards(unittest.IsolatedAsyncioTestCase):
    async def test_empty_response_guard(self):
        """Test that get_response handles empty choices safely."""
        mock_client = AsyncMock()

        # Mock a response with no choices
        mock_response = MagicMock(spec=ChatCompletion)
        mock_response.choices = []
        mock_response.usage = None

        mock_client.chat.completions.create.return_value = mock_response

        model = OpenAIChatCompletionsModel(
            model="test", openai_client=mock_client, agent_name="test-agent"
        )

        # Use real ModelSettings dataclass
        mock_settings = ModelSettings()
        mock_tracing = MagicMock()

        # This should return an empty ModelResponse instead of crashing
        result = await model.get_response(
            system_instructions=None,
            input=[],
            model_settings=mock_settings,
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=mock_tracing,
        )

        self.assertIsInstance(result, ModelResponse)
        self.assertEqual(len(result.output), 0)

    async def test_message_history_typo_fix(self):
        """Test that the message_history iteration uses self.message_history."""
        mock_client = AsyncMock()

        # Mock a valid response with a tool call to trigger the logic at line 1075
        mock_choice = MagicMock()
        mock_choice.message.content = "Thinking..."
        mock_choice.message.tool_calls = [
            MagicMock(
                id="call_1",
                function=MagicMock(name="test_tool", arguments="{}"),
                type="function",
            )
        ]

        mock_response = MagicMock(spec=ChatCompletion)
        mock_response.choices = [mock_choice]
        mock_response.usage = MagicMock()
        mock_response.usage.prompt_tokens = 10
        mock_response.usage.completion_tokens = 5

        mock_client.chat.completions.create.return_value = mock_response

        model = OpenAIChatCompletionsModel(
            model="test", openai_client=mock_client, agent_name="test-agent"
        )
        model.message_history = []

        # Mock the converter to have tool_outputs
        model._converter = MagicMock()
        model._converter.tool_outputs = {"call_1": "result"}
        model._converter.message_to_output_items.return_value = []

        # Use real ModelSettings dataclass
        mock_settings = ModelSettings()
        mock_tracing = MagicMock()

        try:
            await model.get_response(
                system_instructions=None,
                input=[],
                model_settings=mock_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=mock_tracing,
            )
            passed = True
        except Exception as e:
            print(f"Caught exception: {type(e).__name__}: {e}")
            import traceback

            traceback.print_exc()
            passed = False

        self.assertTrue(
            passed, "Typos in message_history iteration or guards caused a crash"
        )

    def test_model_response_null_output_guard(self):
        """Test that ModelResponse.to_input_items handles None output."""
        response = ModelResponse(output=None, usage=Usage(), referenceable_id="test-id")

        # This should return an empty list instead of crashing
        items = response.to_input_items()

        self.assertEqual(items, [])
        self.assertIsInstance(items, list)


if __name__ == "__main__":
    unittest.main()
