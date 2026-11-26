#!/bin/bash
# Build only: never copies into EFI, loads kexts, or reboots.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import hashlib, io, json, pathlib, subprocess, urllib.request, zipfile
root = pathlib.Path.cwd()
deps = json.loads((root / 'Scripts/dependencies.json').read_text())
sdk = deps['MacKernelSDK']
if not (root / 'MacKernelSDK').exists():
    subprocess.run(['git', 'clone', sdk['repository'], 'MacKernelSDK'], check=True)
    subprocess.run(['git', '-C', 'MacKernelSDK', 'checkout', '--detach', sdk['commit']], check=True)
actual = subprocess.check_output(['git', '-C', 'MacKernelSDK', 'rev-parse', 'HEAD'], text=True).strip()
if actual != sdk['commit'] or subprocess.check_output(['git', '-C', 'MacKernelSDK', 'status', '--porcelain']):
    raise SystemExit('MacKernelSDK must match the clean pinned commit; existing changes were not overwritten')
lilu = deps['Lilu']
data = urllib.request.urlopen(lilu['url'], timeout=60).read()
if hashlib.sha256(data).hexdigest() != lilu['sha256']:
    raise SystemExit('Lilu archive checksum mismatch')
# Validate an existing dependency against the pinned archive before using it.
with zipfile.ZipFile(io.BytesIO(data)) as z:
    for item in z.infolist():
        path = pathlib.PurePosixPath(item.filename)
        if path.is_absolute() or '..' in path.parts:
            raise SystemExit('Unsafe archive path')
        if not path.parts or path.parts[0] != 'Lilu.kext' or item.is_dir():
            continue
        dest = root.joinpath(*path.parts)
        body = z.read(item)
        if dest.exists():
            if dest.read_bytes() != body:
                raise SystemExit('Existing Lilu dependency differs: ' + str(path))
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
            dest.chmod((item.external_attr >> 16) & 0o777 or 0o644)
PY
for configuration in Debug Release; do
  xcodebuild -configuration "$configuration" -target WhateverGreen -jobs 2 CODE_SIGNING_ALLOWED=NO
done
