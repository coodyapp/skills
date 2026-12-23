---
name: trace-a-regression
description: Use when a previously working behavior breaks and a reproducible example is available.
version: 1.0.0
author: coody
tags: debugging, testing, regression
license: MIT
---

# Trace a regression

Follow this procedure when a previously working behavior breaks:

1. Record the inputs, environment, expected result, and actual result.
2. Reproduce the failure in an isolated test. If it passes, report the missing conditions and pause.
3. Trace the first incorrect value to its producer. Record the file and symbol.
4. Make the smallest change that corrects the value at its source. Keep unrelated edits intact.
5. Rerun the failing test and the closest existing suite.

Return the cause, the change, exact verification commands, and remaining uncertainty.
