# Linux 7.5 Driver Core Capability Engine

## Purpose and upstream basis

This contract assimilates the Linux 7.5 Driver Core merge into LKFM as a versioned, evidence-backed capability domain. It is separate from the Platform Profile engine, although both may contribute observations to the same hardware and kernel qualification record.

The primary upstream anchor is the Linux merge commit [f2ff61f518c31c511059a2891418024190ad34ae](https://github.com/torvalds/linux/commit/f2ff61f518c31c511059a2891418024190ad34ae), which merged `driver-core-7.5-rc1`. The merge includes driver-override opt-in restrictions, core lifetime/deferred-probe fixes, device-link and firmware-node fixes, compiler-attribute work, and substantial Rust driver, PCI, SR-IOV and VFIO infrastructure.

The related DRM/Rust integration merge is [361e242db296dd387eda145115d146b65919e665](https://github.com/torvalds/linux/commit/361e242db296dd387eda145115d146b65919e665). Its Rust/PCI summary includes SR-IOV lifecycle and PF/VF data sharing plus VFIO prerequisites. These are related but distinct merge anchors; do not collapse them into one patch or claim that every downstream kernel has them.

The Phoronix overview is useful secondary context: https://www.phoronix.com/news/Linux-7.5-Driver-Core. Kernel merge commits and source trees remain authoritative.

## Capability domains

1. **Driver override admission**
   - Matching through `driver_override` is opt-in per driver by default.
   - `allow_driver_override` is an expert boot-time compatibility escape hatch for otherwise non-opted-in matches; such matches taint the kernel and the driver module.
   - The Linux 7.5 merge preserves untainted override support for specific existing users, including VFIO drivers, selected UIO drivers, PCI stub, spidev, rpmsg control/name service, s390 I/O subchannels, i.MX SCU clocks, Qualcomm SLIMbus NGD and Samsung I2S.
   - This allowlist is version-specific evidence, not a permanent universal policy. Later upstream changes may add or remove opt-ins.
   - Documented use cases mentioned during review (vhost_vdpa/virtio_vdpa, gpio-aggregator, simple-pm-bus and SPI new_device) require verification against the exact merged source before being marked supported. Do not infer that a review note means an opt-in patch has landed.

2. **Rust driver lifecycle and safety**
   - Driver trait teardown moves toward resource ownership and destructors rather than explicit `unbind()`/`disconnect()` callbacks in the affected abstractions.
   - Device references and resource access must not outlive the bound device lifetime.
   - Revoked devres data must not be exposed after failed probe, unbind or rebind.
   - Record the exact Rust kernel API and configuration; do not infer stable ABI or support from a Rust toolchain alone.

3. **Rust PCI, SR-IOV and VFIO**
   - Rust PCI adds driver-override opt-in, device/domain and reset/error helpers, DMA ownership checks and VFIO-related predicates.
   - Rust SR-IOV introduces PF configuration callbacks, VF registration, typed PF-to-VF shared data and teardown ordering that disables VFs and waits for their removal before PF data is released.
   - Rust VFIO adds device/type-state and PCI variant-driver abstractions, including checks relevant to DMA ownership and SR-IOV configuration.
   - These are Rust driver infrastructure capabilities, not proof that a given GPU/NIC/device driver implements a usable VFIO or SR-IOV function.

4. **Core correctness and diagnostics**
   - `__must_init` compiler annotation support and selected mandatory-field annotations.
   - Deferred-probe loop prevention, driver/uevent lifetime synchronization, device-link synchronization fixes, firmware-node lifetime fixes, kobject release/lifetime hardening and string helpers.
   - Track as source-level changes, not runtime features exposed by BDFS.

## LKFM evidence model

LKFM is authoritative for the normalized capability inventory and qualification state. Each observation must bind to:
- kernel release and exact source commit;
- flavour, patch queue digest and config digest;
- architecture, compiler/toolchain and build identifier;
- artifact SHA-256 and provenance record where a build exists;
- evidence source (upstream source, build config, captured runtime observation, fixture);
- observation timestamp and confidence/status.

Use `schemas/lkfm/driver-core-capability.schema.json` and the synthetic fixture under `tests/fixtures/driver-core/`. A fixture is a contract example only; it is not evidence of a live kernel or device.

Keep these states distinct:
- upstream change merged;
- flavour source contains the change;
- configuration enables the relevant code;
- code compiles;
- driver registers/opts into the capability;
- runtime device path is observed;
- functional test passes;
- physical hardware is qualified.

Missing, stale, contradictory or incomplete evidence is `indeterminate`, never a pass.

## Safety and operation policy

- Discovery and qualification are read-only by default.
- Never write `driver_override`, `bind`, `unbind`, `new_id`, `remove_id` or `sriov_numvfs` from LKFM/BDFS automation.
- Never set `allow_driver_override` or alter boot parameters automatically.
- Never force-bind a driver to hardware, detach a host device, enable/disable VFs, assign devices to guests, or change DMA ownership.
- Any future device mutation requires a separate explicit authorization, a narrowly scoped device target, a fresh compatibility check and a documented rollback plan. A generic “proceed” does not authorize those operations.
- Preserve the kernel's default-deny driver-override behavior. Do not recommend the global boot parameter as a routine workaround.
- A tainted match must be reported as tainted and must not be represented as equivalent to an untainted driver opt-in.

## Flavour source-readiness snapshot (2026-12-27)

The exact source checks performed for this integration found:
- **XanMod:** official `xanmod/linux` default branch `7.3`; latest observed release tag `7.3.11-xanmod1` at source commit `519d720f0e1f757760916b2aa67ef1994bffbf33` (2026-12-25). The checked branch/tag listings did not contain a 7.5 branch or tag.
- **Liquorix:** upstream `damentz/liquorix-package` latest observed `x.y/master` branch `7.3/master` at package commit `ce0ac4c73edb79dd3b963865748fa4a44c4935e5`. The checked branch listing did not contain a 7.5/master package branch.

These are dated upstream readiness observations, not 7.5 qualification evidence. The Liquorix package commit is not a Linux kernel source commit and must not be stored as one. Recheck the official upstream branch/tag APIs before any source integration. Until each flavour has an exact 7.5 source commit, patch/config evidence and a successful build, its 7.5 source status remains indeterminate. Do not infer downstream support from the upstream Linux merge alone.

## Flavour and userspace ownership

- **LKFM:** canonical source anchors, schema, evidence provenance, compatibility and fail-closed qualification.
- **Liqxanmod:** shared flavour integration contract and common evidence hand-off.
- **Liquorix / XanMod:** exact source, patch, config, toolchain, build and artifact proof for each flavour.
- **BDFS:** read-only presentation and captured-evidence consumption. It must not become a driver binder, VFIO manager or SR-IOV controller.
- **Kernel driver maintainers:** actual driver opt-ins, PCI/SR-IOV/VFIO implementations and hardware-specific behavior.

## Acceptance gates

1. Pin the upstream merge and relevant follow-up commits by immutable SHA.
2. Validate schema and fixture; reject unknown or contradictory policy states.
3. Confirm each flavour's exact source base before claiming Linux 7.5 support.
4. Inspect config and source for the actual Rust, PCI, SR-IOV, VFIO and override capabilities independently.
5. Add synthetic tests for opt-in, non-opt-in, global escape-hatch taint, PF/VF lifetime and unknown evidence.
6. Keep hardware tests opt-in and non-mutating unless separately authorized.
7. Require independent human review before promotion or merge.

This integration is a qualification and safety contract, not a claim that any of the five repositories currently ships Linux 7.5 or supports a particular device.
