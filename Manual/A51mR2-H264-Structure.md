# A51m AMD H.264 parsed-structure compatibility candidate

Status: experimental, native negotiation and policy tests pass; protected playback
has not yet been tested with this kext loaded. Do not claim download or streaming
playback is repaired before that acceptance.

## Evidence and interpretation

On macOS 25G342, TV playing The 100 Season 5 trailer logs IOGVACodec Gen95,
plugin ATI, submitFrame version 4 and FPH264PreparsedInfo size 688 in the same
session. AppleGVA 113.56 UUID CC4FCC4C-C670-3359-A682-BCBAEA945214 crashes in
field-expansion code at offsets 0x11E9A–0x12193; other runs crash later in object
or timer management. The latter are consistent with memory corruption, but are
not themselves proof of its origin. The downloaded file was reobtained earlier;
its media payload matched the backup and the failure persisted.

AVFQTX_GetMaxParsedStructureVersion ignores its first argument. If its second
boolean is false and a supported Intel generation is detected, it returns 4;
otherwise it returns 2, unless the native detector error flag requires -1.
The AMD path in this mixed-GPU configuration receives version-4 input. Native
submit code dispatches version 4 to a compact header layout, whereas the crash
stack reaches field expansion that accesses a larger layout. This motivates
negotiating the existing version-2 format for the AMD playback configuration.
The repair hypothesis is not a claim that AMD hardware cannot decode H.264.

An ad-hoc signed independent AVPlayer program failed authorization with -11835 /
-12166 before decoding. Its failure says nothing about TV account authorization
or the effectiveness of this candidate. No authorization checks were changed.

## Exact scope

Opt in using -unfairgvah264v2, with -unfairgvaapfsfix and unfairgva=4 retained.
Require Darwin 25.6, one Dell AMD 1002:731f / 1028:099d, and an Intel integrated
GPU. Require the existing original-verifier wrapper to be installed, the exact
AppleGVA header UUID and whole-page digest, and the independently signed code
page digest. Unknown bytes or hardware leave the original page unchanged.

Change two bytes at .02 offset 0x0C57D4DC: NOT BL becomes XOR BL,BL, suppressing
only the detected-Intel choice in this version helper. The original function
still performs detection, preserves its error result, and returns the native
version 2. It does not select or disable a GPU. This is a machine-wide helper
change, not per-title filtering: other protected H.264 titles require regression
tests. HEVC decoding and ordinary unencrypted H.264 limits are separate paths.

The code page is patched in memory. The system shared-cache file is not written.
For APFS re-verification of exactly the 16K block at 0x0C57C000, restore the two
bytes only in bounded scratch storage, verify the complete original digest,
then call the original verifier exactly once and preserve its result. Other
corruption is rejected. The existing board-ID and AVC blocks remain separate.

No changes to keys, content authorization, HDCP policy, IGPU registration,
framebuffers, brightness, power policy, encoder selection or stored video data.
The previously deployed AVC and internal-display fixes are retained unchanged.
This scope does not replace real regression testing after boot.

## Validation

Extract locally signed cache fixtures (never commit Apple bytes):

```
python3 Tools/H264Structure/extract_fixture.py --output /path/to/private-fixtures
clang++ -std=c++14 -O1 -Wall -Wextra -Werror -Wno-deprecated-declarations -pthread -fsanitize=undefined Tests/unfair_h264v2.cpp -o /path/to/test
/path/to/test /path/to/private-fixtures
```

The fixture reader decompresses the original resource fork and checks each page
against its embedded CodeDirectory SHA-256. The test executes copies of the
real 73-byte native function, relocates data references to fixture flags, and
mocks only dispatch_once. It compares 1024 generation/argument/error combinations
before and after the exact production change. It also checks all 24576 single-byte
header/page/block corruptions, exact two-byte mutation, path/version/enable guards,
original verifier return values and scratch exhaustion. Synthetic fixtures cover
policy logic in CI without distributing Apple code.

After loading, verify loaded kext UUID and the H264 v2 attestation/application logs,
then native negotiation returns 2. Test the exact downloaded trailer, then its
streamed counterpart in the original TV app. Check picture, audio, seeks,
fullscreen and both displays; also check known-good Dark Matter, both original
MOV hardware-required probes, HandBrake, brightness and a user-initiated sleep/wake.
No automatic reboot. A successful build or changed negotiation result is not
successful playback acceptance.

## Rollback

Restore the immediate pre-install WhateverGreen bundle and config together.
Alternatively remove only -unfairgvah264v2 at the next boot. Retain unfairgva=4
and all previous fix flags. Backups must be verified before replacing active EFI.
