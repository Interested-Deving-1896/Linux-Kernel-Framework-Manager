# Platform Profile Capability Engine

## Purpose

LKFM coordinates the firmware-neutral Linux platform-profile capability across kernel flavours and userspace consumers. It records what each kernel build and target exposes; it does not invent a universal power controller, infer unsupported hardware capabilities, or directly control firmware.

## Upstream contract

Linux 7.5 moves the common platform-profile core out of ACPI-specific ownership and supports multiple independently registered providers. The stable userspace discovery/control surface is:

- `/sys/class/platform-profile/platform-profile-X/name`
- `/sys/class/platform-profile/platform-profile-X/choices`
- `/sys/class/platform-profile/platform-profile-X/profile`

Each class device represents one provider. The provider may use ACPI, an embedded controller, another platform-specific transport, or software. The core does not discover hardware or interpret firmware descriptions; provider drivers own those operations.

On ACPI systems, `/sys/firmware/acpi/platform_profile` and `platform_profile_choices` remain compatibility interfaces for aggregate selection when `CONFIG_PLATFORM_PROFILE_LEGACY` is enabled. That option defaults on to preserve existing userspace. The aggregate interface can be ambiguous when providers expose different choices and must not be the preferred interface for new consumers. The deprecation plan targets removal after the 2028 LTS only after userspace migration; the date alone does not remove it.

Do not implement or depend on the early proposed `/sys/kernel/platform_profile/*` aggregate ABI: it is not the merged interface described by the current kernel documentation.

## Ownership

- **LKFM** owns the normalized capability contract, kernel/config/source provenance, compatibility policy, evidence correlation, and qualification status.
- **Liqxanmod** owns the shared kernel-flavour provider-consumption contract and primary integration coordination.
- **Liquorix** and **XanMod** own their exact source, patch, configuration, package, and artifact evidence.
- **BDFS** owns OS/userspace capability discovery, presentation, policy, and persistence adapters. It must not duplicate kernel provider logic or silently write sysfs.
- Hardware/vendor drivers own actual profile implementation and firmware/EC interaction.
- Desktop environments and other userspace applications own their UI and user intent.

## LKFM normalized inventory

A discovery snapshot records, per provider:

- stable provider instance identifier and the class-device path;
- provider `name`, supported `choices`, and current `profile` as observed;
- kernel release, flavour, immutable source revision, patch/config digests, architecture, build ID, and artifact SHA-256;
- discovery timestamp and evidence source;
- firmware transport only when independently known; otherwise `unknown`;
- whether the legacy aggregate interface exists, without treating it as authoritative;
- status: `available`, `unavailable`, `unsupported`, or `indeterminate`.

The inventory is observational. A current profile is not a performance measurement, thermal reading, fan reading, power estimate, or proof that firmware achieved the requested behaviour.

## Policy and safety

- Read-only discovery is the default.
- A profile write is a distinct, explicit userspace operation. It requires a user-selected provider and a value present in that provider's current `choices`.
- Never broadcast a profile to every provider by default. Different providers may represent different domains and may expose incompatible choices.
- Do not write `custom` to the aggregate interface; do not assume aggregate writes are atomic. The documented legacy aggregate operation can apply sequentially and leave earlier providers changed if a later provider fails.
- No automatic profile changes based on guessed battery, thermal, workload, or performance state.
- Missing sysfs nodes, permissions, malformed values, stale snapshots, provider removal, or inconsistent reads yield `indeterminate`, not success.
- Never install/load modules, change boot/EFI/NVRAM/firmware, or modify kernel configuration on a host as part of discovery.
- Kernel profile selection is not a monitoring API. Use separately qualified telemetry sources for actual power, temperature, fan, and performance observations.

## Compatibility lifecycle

1. Discover per-provider class devices first on all systems.
2. Use the ACPI aggregate path only as a legacy compatibility fallback where present.
3. Keep legacy compatibility enabled in downstream configurations unless there is an explicit, tested userspace migration policy.
4. Record the effective `CONFIG_PLATFORM_PROFILE` and `CONFIG_PLATFORM_PROFILE_LEGACY` values for every kernel build.
5. Do not disable the legacy option merely because the new class interface exists in the kernel; require released consumer support and migration evidence first.

## Validation plan

- Schema-validate deterministic inventory snapshots and negative fixtures.
- Test zero, one, and multiple providers; differing choices; provider disappearance; stale reads; permission denial; malformed sysfs values; and legacy-only systems.
- Test read-only discovery without requiring hardware.
- Test writes only in a disposable mock/sysfs harness first, with provider/value allowlists and explicit user intent.
- Keep compile, mocked API, live-device functional, and physical hardware qualification as separate evidence levels.
- Do not claim support for a flavour or device based solely on the presence of generic core code.

## Upstream references

- Linux kernel userspace API: https://www.kernel.org/doc/html/next/userspace-api/sysfs-platform_profile.html
- Linux 7.5 platform-profile merge: https://kernel.googlesource.com/pub/scm/linux/kernel/git/rafael/linux-pm/+/refs/tags/platform-profile-7.5-rc1
- Phoronix overview: https://www.phoronix.com/news/Linux-7.5-Platform-Profile
