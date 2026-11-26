# A51m R2 H.264 hardware decode limits (2026-11-26)

This document records the initial investigation at commit `5ad370e`. The later
scoped implementation and deployment procedure are documented in
[A51mR2-AVC-Fix.md](A51mR2-AVC-Fix.md).

## Finding

With `unfairgva=4` and the existing opt-in APFS experiment enabled, macOS 25G342
AMDRadeonVADriver2 returns an AVC capability height of 2304 and pixel budget of
9437184. Its `AvdCapability::checkCapabilityList` compares input width, height and
area against these fields before selecting the decoder. Driver UUID:
`1181E2CA-31B3-3DF0-90E2-3AE70552D753`.
The observed `VAAcceleratorInfo::getExtraIdInfo` inputs were hardware ID 5,
sub-ID 1. The returned configuration fields at offsets 0x20, 0x30 and 0x34 were
9437184, 4096 and 2304 respectively. This mapping is verified by disassembly,
live debugger reads, and the single-variable experiment below.

## Tests

All successful entries below emitted 30 frames with no callback errors and
reported `UsingHardwareAcceleratedVideoDecoder=true`.

| Input | Unmodified decoder | Local height experiment | Height + area experiment |
|---|---|---|---|
| H.264 1920x1080, L5.2 or L6.0 | Pass | — | — |
| H.264 3840x2160 / 2176 / 2192 / 2304 | Pass | — | — |
| H.264 4096x2304 L5.2 | Pass | — | — |
| H.264 1920x2320 / 2336 | Fail -12913 | — | — |
| H.264 3840x2320 | Fail -12913 | — | — |
| H.264 3600x2336 L5.2 | Fail -12913 | Pass | — |
| H.264 3840x2560 L6.0 | Fail -12913 | Fail -12913 | Pass |
| H.264 4112x1080 | Fail -12913 | — | — |
| HEVC 3840x2560 | Pass | — | — |

Re-encoding the two screen-recording excerpts as H.264 at their original sizes
still failed unmodified; scaling the height to 2304 made both pass. The retained
3840x2560 screen-content excerpt passed the private height+area experiment, and
its first NV12 frame was byte-identical to FFmpeg CPU decoding (14745600 bytes).
This initial excerpt was re-encoded. Subsequent tests on the restored original MOVs
also succeeded: both emitted 30 hardware-decoded frames, and each original first
NV12 frame was byte-identical to FFmpeg CPU decoding. The 3600x2336 original
needed only the height change; 3840x2560 needed both height and area changes.
A subsequent UUID-guarded run on each original submitted and output **600 frames**,
with hardware acceleration confirmed, zero callback errors and successful finish/wait.
This is a longer excerpt test, not a whole-file validation. A diagnostic
L5.2 clip larger than the L5.2 frame-size budget was also generated; do not recommend
that invalid level/size combination as a delivery format.

The successful ordinary probe created an AMDNavi10VideoContext in its associated
VTDecoderXPCService, with nonzero accumulatedGPUTime. Merely finding an AMD Metal
client or a zero/null VideoToolbox GPURegistryID would not establish that result.
Apple's SDK documents that built-in GPU decoding can return a null registry ID.

## Boundaries and status

- Both original MOVs failed forced hardware decode and passed short software tests
  earlier in this boot. The user restored them from Trash to Downloads during the
  investigation. The successful original-stream experiments above used those
  restored originals, with no rewriting or re-encoding of the input files.
- No permanent H.264 limit patch is implemented or installed. EFI and the existing
  APFS experiment remain unchanged. After the local experiment exited, ordinary
  3600x2336 decoding still failed while 3840x2304 still passed, confirming the
  experiment did not globally lift the limit.
- The older APFS/shared-cache page-in failure and this capability rejection are
  separate issues. No new evidence here proves the APFS workaround permanent.
- This is strong evidence for a macOS driver capability rejection, not evidence
  of damaged originals or an absolute silicon height ceiling. AMD's Linux Navi1x
  capability table advertises AVC 4096x4096; that is supporting context, not proof
  of every format working with Apple's driver/firmware.
- Original-stream excerpts and first-frame pixel checks passed. A production change
  still needs pixel checks across more frames,
  seeks, sustained decoding and driver/OS fingerprint guards. Do not ship a broad
  constant replacement: shared-cache patching also needs to avoid reintroducing
  the page-in checksum problem already investigated in this repository.

Source context: https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/amd/amdgpu/nv.c
(`nv_video_codecs_decode_array`, Navi1x AVC 4096x4096).
