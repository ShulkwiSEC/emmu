# Emmu Dynamic Web Plugins Guide

The `emmu` scanner has been refactored to support dynamically registered web bug bounty steps! 
Instead of modifying the core UI and database for every new type of scanner step, `emmu` provides a unified `PluginRegistry` so any python step you drop into `core/bugbounty/web/scanner/steps/` can build its own UI tab automatically.

## 1. Registering the Step and UI Tab

When declaring your new step logic in `core/bugbounty/web/scanner/steps/`, you can use the `PLUGIN_REGISTRY` to register a UI tab.

```python
from core.bugbounty.web.scanner.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

# Register a custom UI tab
# This adds a new tab in the target details view in the frontend.
PLUGIN_REGISTRY.register_ui_tab(
    id="my_custom_plugin",
    name="My Plugin Tab",
    icon="🚀",
    color="blue",
    render_js='''
    // Dynamic JS to render incoming items
    // "it" represents a single item stored in plugin_data
    return `<div class="finding-card">
      <div><strong>Data:</strong> ${it.some_key}</div>
    </div>`;
    '''
)

@register_step("my_custom_plugin")
async def step_my_custom_plugin(ctx, batch, tm):
    """
    Your processing logic per URL batch.
    """
    findings = []
    for url in batch:
        # Check logic here
        findings.append({
            "url": url,
            "some_key": "vulnerable parameter"
        })
        
    # Save the custom plugin data directly to the database via TargetManager
    # This automatically updates the JSON `plugin_data` column and triggers the UI!
    tm.add_plugin_data(ctx.target_id, "my_custom_plugin", findings)
```

## 2. Emitting to `plugin_data`

In the past, `scan` steps had to rely solely on sending stringified logs and standard `findings`.
Now, you can attach any arbitrary JSON-serializable list or dictionary directly to the target record!

Use `tm.add_plugin_data(target_id, plugin_id, data)` inside your step. 
The data you append will automatically flow straight from the local SQLite database up through the Flask routes and into JavaScript.

## 3. UI Flow

Once registered, `emmu`'s front-end code will:
1. Dynamically add `My Plugin Tab` into the Sidebar navigation within an individual Target's view.
2. Build a content pane for your plugin.
3. Keep track of specific finding counts on the global `/targets` page list metrics.

Since `render_js` accepts an ES6 string interpolation function context (`it`), you can stylize the custom elements to exactly match your plugin needs—all without having to touch `templates/ui/target_dashboard_web.html` manually!

See `core/bugbounty/web/scanner/steps/business_logic.py` for a real-world example of this system in action.
