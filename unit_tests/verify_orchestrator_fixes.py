import asyncio
import logging
from unittest.mock import MagicMock, patch

from cai.sdk.agents.items import MessageOutputItem
from core.app import EventRequest, handle_event

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("emmu-test")


async def test_null_files():
    logger.info("🧪 Testing handle_event with files=None...")
    req = EventRequest(text="Hello", files=None)  # type: ignore

    # Mocking EMMU_MANAGER.agents and Runner.run
    mock_agent = MagicMock()
    mock_agent.name = "test-agent"

    mock_result = MagicMock()
    mock_result.new_items = []
    mock_result.final_output = "Mock Reply"

    with patch("core.app.EMMU_MANAGER") as mock_manager, patch(
        "cai.sdk.agents.Runner.run", return_value=mock_result
    ), patch("core.router.SpecialistRouter.route_query", return_value=None):
        mock_manager.agents = [mock_agent]

        try:
            response = await handle_event(req)
            logger.info(f"✅ Response: {response}")
            assert response["ok"] is True
            assert response["reply"] == "Mock Reply"
        except Exception as e:
            logger.error(f"❌ Test failed: {e}")
            import traceback

            logger.error(traceback.format_exc())


async def test_final_output_priority():
    logger.info("🧪 Testing final_output priority over ItemHelpers...")
    req = EventRequest(text="Hello", files=[])

    mock_agent = MagicMock()
    mock_agent.name = "test-agent"

    # Mock result with both final_output and message items
    mock_result = MagicMock()
    mock_result.final_output = "Final Priority Output"

    mock_item = MagicMock(spec=MessageOutputItem)
    mock_result.new_items = [mock_item]

    with patch("core.app.EMMU_MANAGER") as mock_manager, patch(
        "cai.sdk.agents.Runner.run", return_value=mock_result
    ), patch("core.router.SpecialistRouter.route_query", return_value=None), patch(
        "cai.sdk.agents.items.ItemHelpers.text_message_outputs",
        return_value="Item Text",
    ):
        mock_manager.agents = [mock_agent]

        response = await handle_event(req)
        logger.info(f"✅ Response with final_output: {response}")
        assert response["reply"] == "Final Priority Output"


async def test_items_fallback():
    logger.info("🧪 Testing fallback to ItemHelpers when final_output is missing...")
    req = EventRequest(text="Hello", files=[])

    mock_agent = MagicMock()
    mock_agent.name = "test-agent"

    mock_result = MagicMock()
    mock_result.final_output = None
    mock_result.new_items = ["some_items"]

    with patch("core.app.EMMU_MANAGER") as mock_manager, patch(
        "cai.sdk.agents.Runner.run", return_value=mock_result
    ), patch("core.router.SpecialistRouter.route_query", return_value=None), patch(
        "cai.sdk.agents.items.ItemHelpers.text_message_outputs",
        return_value="Fallback Reply",
    ):
        mock_manager.agents = [mock_agent]

        response = await handle_event(req)
        logger.info(f"✅ Response with fallback: {response}")
        assert response["reply"] == "Fallback Reply"


if __name__ == "__main__":
    asyncio.run(test_null_files())
    asyncio.run(test_final_output_priority())
    asyncio.run(test_items_fallback())
