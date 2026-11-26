# AMD H.264 capability investigation — diagnostic tools only

These tools reproduce a macOS 25G342 / RX 5700M capability-table limit while
`unfairgva=4` remains enabled. They are not a deployed fix and are not used by the
WhateverGreen build. No boot configuration, system file, or shared-cache byte is
changed by the capability experiment. The LLDB experiment changes only the
new probe process's returned heap configuration and process-local control flow.

Build the probe:

```sh
clang -g -fobjc-arc -Wno-deprecated-declarations probe.m -framework Foundation -framework AVFoundation -framework VideoToolbox -framework CoreMedia -framework CoreVideo -framework Metal -o probe
./probe /absolute/path/input.mp4
```

The default requires hardware decode. A second argument `software` allows
software fallback; it does not force software decode. A successful hardware test
must report `hardwarePropertyStatus=0 usingHardware=1` and successful output.
`VT_PROBE_FRAMES` selects 1–600 submitted samples (default 30); asynchronous
frames are drained every 30 samples to bound outstanding work. `VT_PROBE_DUMP` optionally writes the first decoded NV12 frame. `VT_PROBE_HOLD`
keeps a successful session alive for 12 seconds for read-only IORegistry inspection.

## Controlled debugger experiment

Run from this directory with a disposable test video. In LLDB, set
`target.env-vars VT_PROBE_INPROCESS=1`, break at
`VTIsSecTaskEntitledForInProcessH264AndVP9Decode`, and make that breakpoint return
1 and continue. Import `trace_caps.py` before `run`. This changes only this test
process to use in-process decoding; normal apps continue using the decoder service.
The entitlement experiment was not usable as a standalone signed probe on this host;
do not modify system security settings or application entitlements for these tests.

With no `VT_CAP_EXPERIMENT`, the Python callback only records capability data.
With `VT_CAP_EXPERIMENT=height` in the debugger's environment, it changes the
returned AVC height from 2304 to 4096. `height-area` additionally changes the
returned pixel budget from 9437184 to 16777216. Those values are experimental,
not a claim that every size up to 4096 square has been validated. The callback
requires the exact driver UUID and observed device/configuration values; it does
not patch executable code or the shared cache. `VT_CAP_TRACE` selects the JSONL
output. Do not inject these diagnostics into other applications or system services.

See `Manual/A51mR2-AVC-Limits.md` for observed results and remaining validation.

## Exact production-policy experiment

`trace_cap_page.py` replaces the separate heap-capability experiment for testing
`kern_unfair_avc.hpp`. Its debugger callback checks the module UUID, full header
and full capability-page hashes, then changes the two production bytes only in
the probe's private address space. Use the same isolated in-process decoding
setup above and import this module instead. `AVC_TRACE` selects the JSONL log.
`preview-probe.m` exercises AVAssetImageGenerator at three positions; link it with
Foundation, AVFoundation, CoreGraphics and CoreMedia. `vt-observer.c` is an optional
DYLD interposer for a disposable test process; it only logs hardware-decode
properties after session creation. For shared-cache internal calls that bypass
interposition, `observe_decode.py` queries the same read-only property at the
first decode call of each session in the debugger-owned process. It is not part of the shipped kext or app.

These diagnostics do not validate EFI boot activation. See
`Manual/A51mR2-AVC-Fix.md` for the required post-boot checks.
