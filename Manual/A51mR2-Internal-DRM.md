# A51m R2 internal-display DRM regression

Branch `fix/internal-drm-policy-20261126` builds on the AVC/APFS fixes and keeps
`unfairgva=4`. This is a machine/version-specific compatibility change. The
pre-reboot tests below pass. Actual protected playback, startup, brightness and
sleep/wake acceptance require the owner's later reboot and remain pending.

## Incident and regression mechanism

On the reference machine, the same Dark Matter episode displays on the external
monitor and is black on the AUO internal eDP panel. TV is using the AMD HEVC
path, with successful content-key responses and decoder-session creation.
AGDC reports repeated internal-port HDCP authentication failures, while the
external port authenticates. WindowServer reports protected command-buffer
failures. The correlation is strong; it is not a frame-by-frame proof of the
user's separate flashing symptom.

The [original machine report](https://github.com/kingo132/a51m-r2-5700m-hackintosh/issues/15#issuecomment-1575531625)
used `CFG_LINK_FIXED_MAP=1` for DRM and mentioned a startup glitch. The November
14/15 change to `CFG_LINK_BUILT_IN_MAP=1` avoided a fixed-mapping displaypolicyd
synthetic-to-real EDID identity transition. Built-In and Fixed differ for
protection level zero. Prior offline protected-level comparisons did not establish
real protected playback after that configuration change.

## Scope

Opt in with `-unfairgvadrmfix`. Requirements:

- Darwin 25.6, `unfairgva=4`, and the existing APFS verification-copy hook active.
- Exactly one external-class GPU: Dell 1002:731f / 1028:099d.
- Injected `CFG_LINK_BUILT_IN_MAP=1`, no injected `CFG_LINK_FIXED_MAP` property,
  and explicit `applbkl=0` for the independent backlight driver.
- Framebuffer UUID `F527F501-CD46-34D0-AEB3-C8E5C8ADF2C8`, plus SHA-256 matches
  for all six complete native functions used to establish the policy.
- At each call: exact native AmdLink vtable, initialized native feature result,
  link index 0, eDP connector 20, and native Built-In/Internal both exactly one.

One route on `AmdLink::getFeature` returns Fixed only for feature 13 at **five
exact native return PCs** in the HDCP stack:

1. Proxy initialization.
2. Proxy protection-level calculation.
3. Proxy HDCP programming.
4. HDCP1 library command initialization.
5. HDCP2 library command-header construction.

The last two are necessary: the proxy's existing fixed branch calls `setState`,
which descends into these library methods. Changing only the three proxy queries
would leave the downstream internal-link command format inconsistent.

The link object's Fixed byte is never changed, even temporarily. No global
Fixed property is installed. Ordinary feature queries, hotplug, display mapping,
clamshell, power policy and brightness callers retain their original answers.
External connectors retain native HDCP authentication and error behavior.
Native content licensing, FairPlay keys and the external-display protection
policy are not modified. This restores Apple's existing fixed-internal-link
HDCP command path only for the identified built-in eDP link.

A dedicated callback in UNFAIR avoids registering the image through RAD's
optional legacy backlight path. `kern_rad.cpp`, `kern_rad.hpp`, displaypolicyd,
A51mR2Backlight and all brightness configuration remain unchanged.
Unknown versions, fingerprints, call sites, links or error results fall through
to native behavior. Fingerprint failures produce a diagnostic rather than an
attempt at a similar offset. No hardware or service is hot-patched by the build.

## Verification

CI runs the policy/guard test and pinned Debug/Release builds. The local fixture
reader extracts exact functions from the local SystemKernelExtensions.kc,
verifies the matching image UUID, and retains bytes privately. Do not commit or
upload those Apple code bytes or private EFI/log files.

```sh
python3 Tools/InternalDRM/extract_fixture.py --output /private/tmp/a51-drm-fixtures
clang++ -std=c++14 -O1 -Wall -Wextra -Werror -Wno-deprecated-declarations -pthread -fsanitize=undefined Tests/unfair_drm.cpp -o /private/tmp/unfair-drm
/private/tmp/unfair-drm /private/tmp/a51-drm-fixtures
```

The native test runs the unchanged initialization, protection update, programming,
HDCP1 and HDCP2 instruction bodies in **owned process memory** with the same
shared policy helper used by the kext. Controller, event registration, stream-ID,
capability read and hardware submission boundaries are explicit mocks. Tests
compare legacy Fixed, scoped Built-In, unmodified Built-In, external and disabled
cases, including both enable/disable command formats. They prove the intended
native branches and metadata, not actual GPU encryption or TV rendering.

Coverage includes exact caller return addresses, ordinary callers still seeing
Fixed=0, immutable link bytes, invalid feature/error/class/index/connector flags,
bounded UUID parsing, all 2042 one-byte function corruptions rejected, and 16000
concurrent updates without leaking Fixed state. Existing APFS and AVC policy tests
also pass. Static analysis and Debug/Release builds pass.

## Installation and runtime acceptance

Back up the complete active EFI and verify its file hashes before replacing
WhateverGreen. Add only `-unfairgvadrmfix` to the existing boot arguments. Preserve
`-unfairgvaapfsfix`, `-unfairgvaavcfix`, `unfairgva=4`, Built-In=1 and the separate
backlight kext. Validate the configuration with its matching ocvalidate.
A rollback should restore the immediate previous bundle and config together.
Removing just the new flag also disables the DRM route at the next boot.

No automatic reboot. After the owner reboots:

- Confirm the staged binary UUID is actually loaded, then the exact-attestation
  and scoped-call logs. A loaded kext alone is insufficient.
- Same protected episode on internal and external displays, windowed/fullscreen,
  seeks and several minutes of playback; check picture and flashing separately.
- Confirm ordinary Fixed remains NO; check startup displaypolicyd assertions,
  brightness keys/slider, both displays, mode changes and sleep/wake.
- Recheck hardware-required decoding of both original MOVs, HandBrake and preview.

A pre-reboot test pass must never be described as all these runtime checks passing.
