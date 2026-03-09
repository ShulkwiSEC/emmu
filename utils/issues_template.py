import os
import yaml
TEMPLATE_DIR = ".github/ISSUE_TEMPLATE"

def load_issue_templates():
    templates = []

    if not os.path.exists(TEMPLATE_DIR):
        return templates

    for file in os.listdir(TEMPLATE_DIR):
        if file.endswith(".yml") or file.endswith(".yaml"):
            path = os.path.join(TEMPLATE_DIR, file)

            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            templates.append({
                "file": file,
                "name": data.get("name", file),
                "description": data.get("description", ""),
                "title": data.get("title", "")
            })

    return templates