---
name: find-siblings
description: Search for other kernel code paths that may contain the same bug pattern and report candidates for human review.
---

# Find Siblings

1. Reduce the bug to a precise semantic pattern, not merely a text match.
2. Search related implementations, callers, architecture variants, drivers, and compatibility paths.
3. Use Coccinelle or other static-analysis tools only when available and configured; record tool/version and exact command.
4. Classify each hit as confirmed, plausible, or false positive with path and line/commit evidence.
5. Do not modify any candidate site. Recommend focused tests or reviewer follow-up.

A search with no hits is not proof that no sibling bug exists. Preserve uncertainty and report search coverage.
