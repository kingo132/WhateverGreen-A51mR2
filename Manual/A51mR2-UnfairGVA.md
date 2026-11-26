# A51m R2: retain unfairgva=4 during APFS verification

**Experimental, opt-in, not installed or runtime validated.** This is a narrow
mitigation for the captured 25G342 cache block, not a general replacement for
WhateverGreen's shared-page patching architecture. The current machine remains on
official WhateverGreen 1.7.1, with its original EFI configuration and fault scene.

## Problem and provenance

On the reference iMac20,2 SMBIOS / RX 5700M machine, HandBrake scans and QuickLook
waited for VideoToolbox while VTDecoderXPCService repeatedly terminated with
`SIGBUS / FS pagein error:94`. APFS reported compressed-data verification failures.
The current binary matches upstream 1.7.1 exactly; see [provenance](../README-A51mR2.md).

The original `unfairgva=4` hook calls Apple's code-signature page validator, then
replaces `board-id` with `hwgva-id` in the shared file page. That retains iMac20,2
as the system identity while selecting iMacPro1,1's AppleGVA policy.

For the affected `dyld_shared_cache_x86_64h.02`:

- Main dyld cache UUID: `5a3da575-f02e-33dc-9b14-f663050011e6`.
- APFS block: offset `0x0c64c000`, size 16 KiB; modified bytes at `+0x946..+0x94a`.
- Observed hash: `fa4fd4ec428a89d3b6efbad8f0b41962f774d3be1a7905c85812b6a7507f811f`.
- Expected original hash: `9be1503b36ee49c9f5ee48ea6f6d7ad0e189b784f6f6e6e44118aea4515baecc`.
- Raw compressed resource-fork data, decompressed separately, contains `board-id`.
  All 188548 signed pages of that subcache match their embedded CodeDirectory.
- Ordinary read contents differ by exactly the five bytes changed by WhateverGreen.
  Reversing only these bytes in an offline copy reproduces the expected APFS hash.

APFS refills missing 4 KiB pages while retaining valid neighbours, then verifies
the 16 KiB group. A resident patched neighbour can therefore cause a later
verification failure. This explains how a previously working boot may fail later;
the exact eviction that first triggered this machine was not traced.

The flag's historical DRM purpose is documented in the owner's
[2022 test discussion](https://github.com/kingo132/a51m-r2-5700m-hackintosh/issues/8#issuecomment-1232826814).
FairPlay 1.x worked in that report, while Apple TV+ and Safari Netflix still failed.
Removing the flag is not assumed to preserve all compatibility behavior.

## Implementation

The existing board-id patch and hwgva-id property remain unchanged. With the
additional experimental boot argument `-unfairgvaapfsfix`, only `unfairgva=4` on
Darwin 25.6 can install a wrapper around `_VNOP_VERIFY`. All required symbols must
resolve first. No parameter is added automatically to the machine's EFI.

The wrapper accepts only:

1. One of two exact system-cache paths, the captured offset and a 16384-byte buffer.
2. The observed non-context decmpfs data-verification call shape, including flags 0.
3. The expected patched string at the captured position.
4. A full 16 KiB SHA-256 match to the independently verified original **after only
   five bytes are restored in a private scratch copy**.

It then calls the **original filesystem verifier exactly once** with that copy,
the same vnode/offset and remaining arguments. Its return code and output arguments
are preserved, including all failures. Neither the input buffer, file cache, nor
disk contents is changed by this wrapper. The running AppleGVA mapping keeps the
original unfairgva behavior. This is not a per-process COW rewrite.

Eight preallocated scratch slots avoid allocation, waiting and 16 KiB kernel stack
usage on the verification path. Slots are acquired with bounded atomic attempts.
If all slots are busy, the original buffer and original behavior are retained;
that call can still fail. A mismatch or unsupported input similarly falls through.
The fixed digest intentionally stops this mitigation from silently handling future
cache versions. This is not a generic error-code suppression rule.

The on-disk reference kernel's `_VNOP_VERIFY` disassembly reads nine arguments,
consistent with Apple's current declaration. `_SHA256_Init/Update/Final` exist and
are dynamically resolved, avoiding new private-symbol KPI imports. Their ABI and
the wrapper's actual behavior remain subject to a controlled live test.

## Validation performed

- Unmodified official 1.7.1 built successfully with Xcode 26.2.
- Candidate Debug and Release builds succeed (existing upstream warnings remain).
- C++ tests use the production policy and scratch-pool helper. With the private
  captured block they use real SHA-256 and reproduce the original digest.
- An additional one-bit change at every one of the 16384 byte positions is rejected.
- Wrong path, offset, size, flags, context shape, pristine/null input, pool exhaustion,
  original verifier errors and 16-thread scratch-pool concurrency are tested.
- Plain and UndefinedBehaviorSanitizer tests pass. AddressSanitizer on the reference
  host aborts during libpthread initialization before test entry (`Token from the
  kernel is 0`); no ASan pass is claimed.
- Public CI uses a synthetic fixture with a documented fingerprint adapter; it
  cannot validate Apple's private bytes or actual kernel/APFS behavior.

No Apple cache bytes, MOVs, crash reports, serial numbers or personal EFI are included
in this repository. The 16 KiB real fixture remains local.

Run host tests on macOS:

```sh
mkdir -p build/tests
clang++ -std=c++14 -Wall -Wextra -Werror -Wno-deprecated-declarations -pthread \
  -fsanitize=undefined Tests/unfair_verify.cpp -o build/tests/unfair_verify
build/tests/unfair_verify
# Optional private captured 16 KiB patched block:
build/tests/unfair_verify /absolute/path/to/dyld02-error-16k.bin
bash Scripts/build-a51m.sh
```

## Runtime acceptance still required

Do not label this a repaired machine based on compilation or an offline hash test.
The current fault scene must remain intact until the user chooses a test window.
A later controlled test needs the candidate kext plus its explicit opt-in argument,
with the original kext/config retained for rollback. No installer is provided.

Confirm the candidate UUID and experiment marker, successful original-verifier
results in the bounded log, both original MOVs scanning/playing, actual hardware
decoder selection and required DRM behavior. A single fresh-boot playback success
does not exercise partial re-page-in; that condition needs separate validation.
Any failed original verification must still fail. Check pool contention and whether
APFS retains or expects properties of the caller buffer not visible in public XNU.
The separate earlier VCN hang investigation is not declared fixed by this change.

## Sources

- [WhateverGreen 1.7.1 implementation](https://github.com/acidanthera/WhateverGreen/blob/1.7.1/WhateverGreen/kern_unfair.cpp)
- [Apple decmpfs](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/decmpfs.c)
- [Apple VNOP_VERIFY declaration](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/vnode_if.h)
- [Related FeatureUnlock investigation](https://github.com/acidanthera/bugtracker/issues/2228#issuecomment-5450443050)

Public XNU sources explain the mechanism; they are not claimed to exactly match
the reference machine's closed-source APFS implementation.
