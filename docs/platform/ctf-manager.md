# CTF Manager

## Purpose

The CTF subsystem manages full events rather than isolated prompts.
It supports challenge refresh, solver orchestration, autosolve loops, leaderboard tracking, and operator follow-up.

Main file:

- `core/ctf/manager.py`

## Supported event backends

The manager ships with clients for:

- CTFd
- rCTF

## Solver workflows

The event config supports three workflow modes:

- `collaborative_swarm`
- `single_bridge`
- `emmuaterasu`

## Event workflow

```mermaid
flowchart LR
    A[Event added] --> B[Refresh challenges]
    B --> C[Select solver workflow]
    C --> D[Launch challenge solver]
    D --> E[Extract candidate flags]
    E --> F[Verify and submit]
    F --> G[Update status, logs, leaderboard]
```

## Core features

- event-level autosolve config
- challenge runtime state
- flag verification and cooldown awareness
- Discord event and thread logging
- team-name based leaderboard rank matching
- prompt templates by category
- workspace snapshots and sandbox execution support

## Persistence and state

The manager tracks:

- active tasks
- challenge launch state
- submission history
- in-flight flags
- event runtime status
- leaderboard cache
- operator follow-up signals

## Sandbox model

The CTF manager can run solver commands in a dedicated sandbox image, with fallback image support and optional autobuild behavior.

## When to use it

Use CTF Manager when you want event lifecycle control, not just a one-off challenge answer.
