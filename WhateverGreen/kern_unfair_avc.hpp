// A51m R2 / macOS 25G342 AVC capability policy. SPDX-License-Identifier: BSD-3-Clause
#ifndef kern_unfair_avc_hpp
#define kern_unfair_avc_hpp
#include "kern_unfair_verify.hpp"

namespace UnfairAVC {
static constexpr uint64_t HeaderOffset = 0x10B00000;
static constexpr uint64_t PageOffset = 0x10B87000;
static constexpr uint64_t BlockOffset = 0x10B84000;
static constexpr size_t PageSize = 4096;
static constexpr size_t PagePatchOffset = 0x760;
static constexpr size_t BlockPatchOffset = 0x3760;
static constexpr uint32_t MaxWidth = 4096;
static constexpr uint32_t MaxHeight = 2560;
static constexpr uint32_t MaxPixels = 3840 * 2560;
static constexpr uint8_t DriverUUID[16] = {
    0x11,0x81,0xe2,0xca,0x31,0xb3,0x3d,0xf0,0x90,0xe2,0x3a,0xe7,0x05,0x52,0xd7,0x53
};
static constexpr uint8_t HeaderDigest[32] = {
    0x31,0xc1,0x9a,0x83,0x53,0xb7,0xb5,0x04,0x49,0x8e,0x8b,0x6a,0xfb,0xe2,0x4a,0x9c,
    0x29,0x85,0x34,0xa0,0x5a,0xa8,0x37,0x01,0x11,0xca,0xb7,0x7f,0x67,0x7b,0x7c,0x23
};
static constexpr uint8_t PageDigest[32] = {
    0x92,0x72,0xa1,0x02,0xf8,0x1d,0xa1,0x08,0xee,0xfe,0x38,0x7b,0x45,0x3d,0xb5,0x5a,
    0xe6,0xe7,0x27,0x68,0x16,0xc8,0xa8,0x3f,0x7e,0x97,0x5a,0x59,0xaf,0x4f,0x65,0x51
};
static constexpr uint8_t BlockDigest[32] = {
    0xce,0x75,0x41,0xa5,0x5e,0xa7,0xd2,0xb9,0xb4,0x8c,0x49,0x19,0xe0,0xcb,0x62,0x1a,
    0x1c,0x62,0x96,0xb6,0xdc,0x61,0xd9,0x7a,0x27,0x7c,0x0d,0x50,0x41,0xd0,0xef,0x85
};
// Eight little-endian uint32 values: AVC/HEVC areas, AVC min/max dimensions,
// then HEVC minimum dimensions. Only AVC area and maximum height change.
static constexpr uint8_t Original[32] = {
    0x00,0x00,0x90,0x00,0x00,0x00,0x1c,0x02,0x40,0,0,0,0x40,0,0,0,
    0x00,0x10,0,0,0x00,0x09,0,0,0x40,0,0,0,0x40,0,0,0
};
static constexpr uint8_t Replacement[32] = {
    0x00,0x00,0x96,0x00,0x00,0x00,0x1c,0x02,0x40,0,0,0,0x40,0,0,0,
    0x00,0x10,0,0,0x00,0x0a,0,0,0x40,0,0,0,0x40,0,0,0
};
inline bool deviceEligible(size_t externalCount, uint32_t vendor, uint32_t device,
    uint32_t subVendor, uint32_t subDevice) {
    return externalCount == 1 && vendor == 0x1002 && device == 0x731f &&
        subVendor == 0x1028 && subDevice == 0x099d;
}
inline bool pathEligible(const char *path) {
    return path && (!strcmp(path, "/System/Library/dyld/dyld_shared_cache_x86_64h.03") ||
        !strcmp(path, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.03"));
}
template <typename Hash>
bool digestMatches(const uint8_t *data, size_t size, const uint8_t *expected, Hash hash) {
    uint8_t digest[32];
    hash(data, size, digest);
    return !memcmp(digest, expected, sizeof(digest));
}
template <typename Hash>
bool attestHeader(const char *path, uint64_t offset, const uint8_t *page, size_t size, Hash hash) {
    return pathEligible(path) && offset == HeaderOffset && page && size == PageSize &&
        !memcmp(page + 0x640, DriverUUID, sizeof(DriverUUID)) &&
        digestMatches(page, size, HeaderDigest, hash);
}
template <typename Hash>
bool patchPage(bool enabled, bool headerVerified, bool codeSignatureValid, const char *path,
    uint64_t offset, uint8_t *page, size_t size, Hash hash) {
    if (!enabled || !headerVerified || !codeSignatureValid || !pathEligible(path) ||
        offset != PageOffset || !page || size != PageSize ||
        memcmp(page + PagePatchOffset, Original, sizeof(Original)) ||
        !digestMatches(page, size, PageDigest, hash))
        return false;
    // Do not change executable instructions, HEVC limits, width or level checks.
    memcpy(page + PagePatchOffset, Replacement, sizeof(Replacement));
    return true;
}
inline bool eligible(const char *path, uint64_t offset, size_t size, uint32_t flags, bool simpleContext) {
    return pathEligible(path) && offset == BlockOffset && size == UnfairVerify::BlockSize &&
        flags == 0 && simpleContext;
}
template <typename Hash>
bool normalize(const uint8_t *input, uint8_t *scratch, Hash hash) {
    memcpy(scratch, input, UnfairVerify::BlockSize);
    if (memcmp(scratch + BlockPatchOffset, Replacement, sizeof(Replacement))) return false;
    memcpy(scratch + BlockPatchOffset, Original, sizeof(Original));
    return digestMatches(scratch, UnfairVerify::BlockSize, BlockDigest, hash);
}
template <typename Hash, typename OriginalVerifier>
int verify(UnfairVerify::ScratchPool &pool, bool inScope, uint8_t *input, Hash hash,
    OriginalVerifier original, bool &usedCopy) {
    usedCopy = false;
    if (!inScope || !input) return original(input);
    auto slot = pool.acquire();
    if (!slot) return original(input);
    if (!normalize(input, slot->bytes, hash)) {
        pool.release(slot);
        return original(input);
    }
    usedCopy = true;
    int result = original(slot->bytes);
    pool.release(slot);
    return result;
}
}
#endif
