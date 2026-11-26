# A51m R2 H.264 capability fix

High-resolution screen recordings at 3600x2336 and 3840x2560 were rejected by
macOS's AMD H.264 capability checks before hardware decode. This opt-in extension
keeps `unfairgva=4` and raises only the AVC height and pixel budget necessary for
these inputs. It applies to the common AMD driver used by HandBrake and Apple's
VideoToolbox/AVFoundation preview path, rather than replacing either application.

## Scope and activation

- Boot arguments: retain `-unfairgvaapfsfix`, add `-unfairgvaavcfix`.
- Exactly one external GPU: PCI vendor 1002, device 731f, subsystem 1028:099d
  (this Dell RX 5700M). The integrated Intel GPU is not counted as external.
- `unfairgva=4`, Darwin 25.6, and a successfully installed original-verifier wrapper.
- Exact AMDRadeonVADriver2 header UUID and complete 4K header fingerprint for
  macOS **25G342**, followed by an independently fingerprinted, code-signature-valid
  capability page. If these checks fail, leave the page unchanged.
- Change AVC maximum height **2304 → 2560** and maximum pixels
  **9437184 → 9830400**. Keep the width limit 4096, HEVC fields, level checks,
  encoder capabilities, DRM board-ID behavior and decode algorithms unchanged.
  This changes two bytes of a verified 32-byte capability table.

The earlier broad debugger experiment used larger values. Those values are NOT
used by this patch. This is a targeted local compatibility fix, not a declaration
of full AVC Level 6 support or all 4096x2560 videos being supported.

## Shared-cache verification

The policy patches the in-memory `.03` capability page at file offset 0x10b87000,
with the table at +0x760. It does not write the system cache file on disk.
Because this is a shared cached page, a later APFS 16K verification may include
these two patched bytes. The existing wrapper now also recognizes exactly the
`.03` block at 0x10b84000. It copies the block into an existing bounded scratch
slot, restores the original capability table only in the copy, and requires the
complete restored block's SHA-256 to match the independently verified original.
It then calls the original filesystem verifier exactly once and propagates its
result. Other alterations, paths, offsets, sizes and verification contexts do not
receive this treatment. Exhaustion falls back to the original verifier unchanged.

The `.02` board-ID normalization remains separate and unchanged. The new policy
cannot activate unless that wrapper has installed successfully. The original
filesystem verifier remains authoritative: no hash-mismatch error is suppressed.

## Pre-reboot validation

- Debug and Release builds and static analysis passed on the target host.
- Real compressed resource-fork fixtures matched the embedded CodeDirectory
  hashes for the header and all four pages of the affected 16K block.
- UBSan tests passed using real fixtures and synthetic CI fingerprints: device,
  header, page and path guards; exactly two changed bytes; 24576 corrupt-byte
  cases; original verifier calls/results; scratch exhaustion. Existing `.02`
  normalization/error/concurrency tests also passed.
- Applying the exact production capability-page change in an isolated debugger
  process, both original MOVs decoded 600 frames, with hardware acceleration
  confirmed and zero callback errors.
- H.264 1080p, 3840x2304 and 4096x2304 controls passed. Out-of-scope width 4112,
  height 2576 and 4096x2560 total pixel count remained rejected. The HEVC control
  remained functional; its driver capability fields are not changed.
- An official HandBrakeCLI 1.11.2 test copy scanned three previews and completed
  a five-second x264 transcode of each original, with zero decoder errors. A
  read-only session observer confirmed `UsingHardwareAcceleratedVideoDecoder=true`
  for every observed scan/job session. The `(nv12, sw)` log suffix describes the
  output frame memory format, not CPU decoding. The test copy was ad-hoc signed
  for debugging; the installed GUI application was not changed.

- AVFoundation image previews succeeded at the beginning, middle and end of
  each original. A session observer confirmed hardware decoding at all six
  positions. This exercises the system media framework, not the actual Finder
  Quick Look UI or continuous playback after boot.

These tests use the exact byte change in a private process. They do not prove
that a newly built kext has loaded or that the callback/header ordering works
in a future boot. The installed-system acceptance check necessarily occurs after
the owner elects to reboot. Do not reboot automatically.

## HandBrake preference

For an x264/software-encoder job to use hardware decoding, enable
`HBUseHardwareDecoder=true` and `HBAlwaysUseHardwareDecoder=true`. The latter
allows hardware decoding even when the entire pipeline is not hardware-based.
Back up the previous preferences first and do not overwrite a running job.
This does not change the output encoder/preset. See the matching 1.11.2 sources
`HBQueueWorker.m` and `libhb/work.c` for the decoder selection policy.

## Installation and rollback

Back up the complete current EFI directory and separately save the current
WhateverGreen bundle/config on the EFI volume. Verify hashes before replacing
only the active WhateverGreen bundle and adding `-unfairgvaavcfix` to boot-args.
Keep the four-byte GPU `unfairgva` property equal to 4 and retain all unrelated
configuration. Run the matching `ocvalidate`, compare the resulting configuration
semantically, and compare untouched EFI hashes. The new kext takes effect only
on the next user-initiated boot.

To roll back, restore the backed-up WhateverGreen bundle and config together.
To disable just the new capability patch, remove `-unfairgvaavcfix`; keep
`-unfairgvaapfsfix` if retaining the earlier APFS mitigation.

## Post-boot acceptance

Confirm the loaded kext UUID against the deployment manifest, then inspect for:

- `A51m AVC policy armed; waiting for exact 25G342 driver pages`
- `A51m AVC driver header fingerprint verified`
- `A51m AVC limits applied: height 2560, area 9830400`

Re-run the unmodified native hardware-required probe on both MOVs, then test the
installed HandBrake GUI and Finder Quick Look with real playback and seeks.
Check decoder crashes and APFS/page-in errors. A loaded kext or boot argument
alone is not proof that the patch applied. Cache eviction verification and
sustained whole-file playback remain additional acceptance checks.
