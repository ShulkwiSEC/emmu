#!/usr/bin/env python3
"""Quick test to verify plugin registration works."""
import sys
sys.path.insert(0, '/mnt/c/Users/shulkwi/Desktop/Work/emmu')

try:
    from core.bugbounty.web.scanner.steps.deep import STEP_REGISTRY, ALL_STEPS
    from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

    print(f"STEP_REGISTRY keys ({len(STEP_REGISTRY)}): {list(STEP_REGISTRY.keys())[:5]}...")
    print(f"ALL_STEPS count: {len(ALL_STEPS)}")
    print(f"\nPLUGIN_REGISTRY tabs ({len(PLUGIN_REGISTRY.ui_tabs)}): {list(PLUGIN_REGISTRY.ui_tabs.keys())}")

    plugins = PLUGIN_REGISTRY.get_ui_plugins()
    print(f"\nPlugins visible to UI:")
    for p in plugins:
        print(f"  - [{p['id']}] {p['icon']} {p['name']}")

    if not plugins:
        print("  (none registered)")
        print("\nDEBUG: manually importing plugin modules...")
        import importlib, pkgutil, os
        steps_dir = '/mnt/c/Users/shulkwi/Desktop/Work/emmu/core/bugbounty/web/scanner/steps'
        for _, name, _ in pkgutil.iter_modules([steps_dir]):
            if name not in ('deep', 'active', 'passive', '__init__'):
                print(f"  Found module: {name}")
                try:
                    m = importlib.import_module(f'core.bugbounty.web.scanner.steps.{name}')
                    print(f"    Imported OK - PLUGIN_REGISTRY now has: {list(PLUGIN_REGISTRY.ui_tabs.keys())}")
                except Exception as e:
                    print(f"    FAILED: {e}")
except Exception as e:
    import traceback
    traceback.print_exc()
