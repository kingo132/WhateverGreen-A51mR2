# WhateverGreen for Alienware Area-51m R2

Independent derivative of [acidanthera/WhateverGreen](https://github.com/acidanthera/WhateverGreen),
retaining the upstream Git history and BSD license. The owner's existing
`kingo132/WhateverGreen` brightness fork is separate and is not the base of this work.

Baseline: upstream **1.7.1**, commit `0762cecc2a70054cd4dc3cf4d08979aca6acd9bb`.
Use `git rev-parse 1.7.1^{commit}` to resolve the exact upstream tag in this repository.

The A51m R2 reference machine's pre-experiment WhateverGreen UUID was
`1EAB6DC3-887F-37A7-82BB-F86E987ED5A3`. That original EFI executable was byte-for-byte identical
to the official 1.7.1 RELEASE archive, SHA-256:
`17944705056d6d929661da2b60dd859e753228aad3ea96a3e8d0d803bc30bd45`.
This identifies the deployed artifact, not a historical local compilation directory.

The old local trees have older commits and, in several cases, uncommitted brightness
changes. None of those changes is imported here. The independent backlight driver
continues to own that function.

## Branches and builds

- `fix/amd-h264-structure-20261126`: macOS 26-wide, address-independent AMD H.264
  structure-version negotiation repair; see `Manual/A51mR2-H264-Structure.md`.
  Playback acceptance after boot remains pending.

- `fix/internal-drm-policy-20261126`: scoped internal-display DRM policy on
  top of the AVC repair; see `Manual/A51mR2-Internal-DRM.md`. Pre-reboot native
  instruction tests pass; actual TV/boot/brightness/wake acceptance is pending.
- `fix/amd-avc-limits-20261126`: device/version-scoped AVC capability extension;
  see `Manual/A51mR2-AVC-Fix.md` for the pre-reboot evidence and boot acceptance.
- `main`: upstream 1.7.1 plus this repository's provenance and pinned build tooling.
- `fix/unfairgva-apfs-20261126`: experimental fix retaining `unfairgva=4`;
  see `Manual/A51mR2-UnfairGVA.md` on that branch for scope and validation limits.

Build on macOS with Xcode using `bash Scripts/build-a51m.sh`. Dependencies are pinned
in `Scripts/dependencies.json`. The script produces Debug and Release artifacts in
`build/`; it does not install them or modify EFI. Building a kext is not a runtime
compatibility test. See the upstream README for the original project's documentation.
