# Branding, Founder, and Media

## Brand profile

emmu's existing brand language is clear:

- Short, memorable lowercase product name: `emmu`
- Security-forward visual identity with black, blue, steel, and cyan accents
- Operator-first tone instead of consumer-app tone
- Tactical interface language: dashboard, missions, targets, findings, writeups, agents, bridges

## Brand assets already in the repo

| Asset | Path |
| --- | --- |
| Primary logo | `/static/images/logo.png` |
| Welcome banner | `/static/images/banner_wellcome.png` |
| PWA icon family | `/static/images/PWAIMAGES/` |
| Public landing videos | `/static/videos/` |
| Additional demo videos | `/vedios/` |

## Founder

<div class="doc-note">
  <div class="eyebrow">Founder</div>
  <h2>@shulkwisec</h2>
  <p class="soft">
    The repository and README establish <code>@shulkwisec</code> as the founder and primary operator identity behind emmu.
    In this documentation set, the founder role is treated as the product owner, brand source, and operating voice.
  </p>
</div>

## Brand principles for future content

When extending marketing pages, UI copy, or demos, keep the current identity consistent:

- Use direct, technical language.
- Prefer "operator", "campaign", "target", and "finding" over generic SaaS terms.
- Show real workflows, not placeholder dashboards.
- Keep the visual style dark, sharp, and infrastructure-like rather than playful.
- Present emmu as a control plane, not a chat toy.

## Media gallery

<div class="media-grid">
  <div class="media-card">
    <h3>Platform intro</h3>
    <video class="video-frame" controls preload="metadata">
      <source src="/static/videos/emmu.mp4" type="video/mp4">
    </video>
  </div>
  <div class="media-card">
    <h3>Running preview</h3>
    <video class="video-frame" controls preload="metadata">
      <source src="/static/videos/emmu_running.mp4" type="video/mp4">
    </video>
  </div>
  <div class="media-card">
    <h3>emmuOEC dashboard demo</h3>
    <video class="video-frame" controls preload="metadata">
      <source src="/static/videos/emmuOEC_dashboard_demo_target_repo.webm" type="video/webm">
    </video>
  </div>
  <div class="media-card">
    <h3>CTF manager demo</h3>
    <video class="video-frame" controls preload="metadata">
      <source src="/static/videos/emmu_ctf_manger_doing_CyberSecurityChallenge.ie_ctf_event.mp4" type="video/mp4">
    </video>
  </div>
</div>

## Demo inventory worth keeping

The current media set already supports product storytelling across:

- End-to-end mission execution
- Automated writeup generation
- CTF solving and event management
- Discord notification trails
- emmuOEC dashboard walkthroughs
- Bug bounty suggestion workflows
- Agent extension and bridge-oriented workflows

## Recommended future media structure

To keep the docs and repo cleaner over time:

1. Keep polished public demo files in `/static/videos/`.
2. Keep raw or oversized source captures in `/vedios/`.
3. Give future clips consistent names: `emmu_<surface>_<scenario>.<ext>`.
4. For every major subsystem, keep at least one short overview clip and one deep walkthrough.
