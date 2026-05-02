# {{ title }}

## Executive Summary
{{ summary }}

---

## Target Information
- Target Type: {{ target_type }}
- Target Name: {{ target_name }}
- Program Handle: {{ program_handle | default("N/A") }}
- Platform: {{ platform | default("N/A") }}
- Environment: {{ environment | default("Production") }}
- Version/Build: {{ version | default("N/A") }}
- Endpoint/Component: {{ endpoint | default("N/A") }}

---

## Severity
- Level: {{ severity }}
- CVSS: {{ cvss | default("N/A") }}
- CWE: {{ cwe | default("N/A") }}
- Severity Justification: {{ severity_justification }}

---

## Vulnerability Details
{{ details }}

---

## Preconditions
{{ preconditions | default("N/A") }}

---

## Steps to Reproduce
{% for step in steps %}
{{ loop.index }}. {{ step }}
{% else %}
1. N/A
{% endfor %}

---

## Proof of Concept (PoC)

{% if poc_requests %}
### Requests
{% for req in poc_requests %}
```http
{{ req }}
```
{% endfor %}
{% endif %}

{% if poc_responses %}
### Responses
{% for res in poc_responses %}
```http
{{ res }}
```
{% endfor %}
{% endif %}

{% if poc_code %}
### Exploit Code
```{{ poc_code_lang | default("bash") }}
{{ poc_code }}
```
{% endif %}

---

## Evidence
{% if evidence_items %}
{% for ev in evidence_items %}
- [{{ ev.label | default("evidence") }}]({{ ev.path }}) - {{ ev.description | default("No description") }}
{% endfor %}
{% else %}
- N/A
{% endif %}

---

## Artifacts
{% if artifacts %}
{% for artifact in artifacts %}
- `{{ artifact }}`
{% endfor %}
{% else %}
- N/A
{% endif %}

---

## Impact
{{ impact }}

---

## Affected Scope
{% for item in affected_scope %}
- {{ item }}
{% else %}
- N/A
{% endfor %}

---

## Mitigation / Recommendations
{% for rec in recommendations %}
- {{ rec }}
{% else %}
- N/A
{% endfor %}

---

## References
{% if references %}
{% for ref in references %}
- {{ ref }}
{% endfor %}
{% else %}
- N/A
{% endif %}

---

## Notes
{{ notes | default("N/A") }}