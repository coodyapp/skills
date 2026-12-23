---
name: agent-handoff
description: Use when transferring unfinished work to another agent or session.
version: 1.0.0
author: coody
tags: workflow, handoff, context
license: MIT
---

# Hand off an unfinished task

Read the original request and inspect the current changes without modifying files. Produce a handoff with five sections:

1. Goal and acceptance criteria in the user's words.
2. Decisions already made and the evidence behind them.
3. Changed files with one sentence on the purpose of each.
4. Checks run, their observed results, and checks still missing.
5. The next reversible action, plus any decision that needs the user.

Exclude credentials, personal details, and raw logs. Keep the handoff under 300 words.
