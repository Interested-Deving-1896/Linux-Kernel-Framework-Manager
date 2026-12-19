---
name: stable-tag
description: Assess whether a kernel fix is suitable for stable backporting and identify candidate stable series for maintainer review.
---

# Stable Tag Assessment

1. Read the patch and its dependencies; identify user-visible impact and regression/security relevance.
2. Check the upstream stable rules and current stable/LTS series from authoritative sources.
3. Verify whether the fix applies cleanly and whether prerequisites or follow-up fixes are required for each candidate series.
4. Separate technical applicability from stable-maintainer policy and timing.
5. Report candidate series, rationale, dependencies, known risks, and evidence timestamps.

Do not add a `Cc: stable` tag or submit a backport. If applicability or policy is unclear, return indeterminate and ask for maintainer review. Inspect and report only.
