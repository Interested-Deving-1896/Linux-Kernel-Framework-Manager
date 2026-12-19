---
name: find-fixes
description: Investigate the origin commit for a Linux kernel bug fix and recommend a Fixes tag only when causality is supported by evidence.
---

# Find Fixes

## Procedure

1. Read the patch and identify the exact behavior being corrected.
2. Trace the affected code and relevant history using immutable commit IDs.
3. Distinguish the commit that introduced the bug from commits that exposed, refactored, or merely touched it.
4. Check blame, surrounding history, related reports, and tests. Consider whether the bug existed in earlier versions.
5. State the candidate commit, subject, affected path, and evidence supporting the causal link.
6. If the origin cannot be established confidently, recommend **no Fixes tag** and explain the uncertainty.

## Output

Return: finding, candidate commit (if supported), evidence, competing candidates, confidence, and unresolved questions.

## Boundaries

Inspect and report only. Do not edit files, create commits/tags, send mail, or assert maintainer acceptance. Never fabricate a commit ID or infer causality from proximity alone.
