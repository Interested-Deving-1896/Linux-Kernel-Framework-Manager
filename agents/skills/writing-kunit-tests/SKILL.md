---
name: writing-kunit-tests
description: Design, write, and review KUnit tests for kernel changes while keeping execution isolated and evidence explicit.
---

# Writing KUnit Tests

1. Identify observable behavior, invariants, boundary cases, failure paths, and concurrency/lifetime concerns.
2. Prefer focused tests near the owning subsystem and follow its existing KUnit conventions.
3. Include positive, negative, boundary, and regression cases; avoid tests that merely restate implementation details.
4. Review cleanup, resource ownership, determinism, and architecture assumptions.
5. State the exact config, toolchain, kernel revision, test command, environment, and result when execution occurs.

Writing or proposing tests does not authorize kernel builds on the host, module loading, booting, or privileged test execution. Use a disposable, explicitly provisioned test environment. Do not claim runtime verification when only static review was performed.
