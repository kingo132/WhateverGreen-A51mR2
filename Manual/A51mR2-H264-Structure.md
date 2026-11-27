# A51m AMD H.264 parsed-structure compatibility

Status: macOS 26 minor-version compatible candidate. Build and policy tests pass;
protected playback still requires a reboot and native TV acceptance tests.

## Evidence and interpretation

On 25G342, TV playing The 100 Season 5 trailer logs `IOGVACodec Gen95`, ATI as
the selected plugin, `submitFrame version:4`, and `FPH264PreparsedInfo size: 688`
in the same session. AppleGVA crashes in field expansion, with later crashes in
unrelated object and timer code consistent with downstream memory corruption.
The downloaded media payload was independently reobtained and matched.

`AVFQTX_GetMaxParsedStructureVersion` returns version 4 when it detects the Intel
generation even though the selected decoder is AMD. It otherwise returns the
native version 2, while retaining a separate native `-1` detector-error result.
The compatibility edit changes only `notb %bl` to `xorb %bl,%bl`, making that
helper choose version 2. It does not select or disable either GPU.

## Upgrade-stable matching

This implementation has no OS build number, AppleGVA UUID, dyld subcache name,
file offset, function address, page digest, or fixed patch offset.

It is enabled for Darwin 25 (macOS 26) when `unfairgva=4`,
`-unfairgvaapfsfix`, and `-unfairgvah264v2` are present, and only on the exact
Dell RX 5700M plus Intel-iGPU topology. At runtime it scans validated shared-cache
pages for a 73-byte semantic signature of
`AVFQTX_GetMaxParsedStructureVersion`. Five RIP-relative displacements are masked,
so function and cache relocation do not matter. The remaining 53 opcode/control-
flow bytes, including the native error path, must match.

The current 5,790,564,352-byte x86_64h shared cache has exactly one match. A page
with zero or multiple matches is left unchanged. After the first match, only the
discovered page is considered. If Apple changes the function semantics or code
shape, the patch fails closed instead of guessing.

APFS re-verification is also dynamic. The code records the discovered 16 KiB
block and opcode position, restores only the two compatibility bytes in bounded
scratch memory, then calls the original verifier exactly once. The original
verifier still checks every byte in the signed block, so unrelated corruption is
not accepted. The shared-cache file on disk is never modified.

## Scope

This is a machine-wide AppleGVA helper correction, not a title-specific bypass.
It does not change content authorization, keys, HDCP policy, DRM identity,
framebuffers, brightness, power policy, encoder selection, stored video data,
HEVC handling, or ordinary AVC dimension limits. The existing AVC and internal-
display fixes remain separate and retain their own guards.

Hiding the Intel iGPU or changing global GPU-selection properties was rejected:
those alternatives affect Quick Sync, display, power, and unrelated media paths.
Changing the AMD parser to accept the mismatched version-4 structure would be a
larger and more version-sensitive driver modification.

## Validation

The synthetic policy test covers relocation changes, every valid page position,
duplicate rejection, the exact two-byte mutation, 1,024 native generation/
argument/error combinations, every one of 16,384 single-byte block corruptions,
original-verifier return preservation, and scratch-pool exhaustion.

After boot, require the loaded kext UUID and the dynamic-signature application
log, then test both download and streaming of the exact trailer. Check picture,
audio, seeks, fullscreen and both displays. Also regression-test a known-good
protected title, HEVC, the two original MOV hardware-decode probes, HandBrake,
brightness, sleep/wake, and Intel media functionality. Build success alone is
not playback acceptance.

## Rollback

Restore the immediate pre-install WhateverGreen bundle and config together, or
remove only `-unfairgvah264v2` for the next boot. Keep `unfairgva=4` and the
previous independent fix flags unless rolling back those fixes as well.
