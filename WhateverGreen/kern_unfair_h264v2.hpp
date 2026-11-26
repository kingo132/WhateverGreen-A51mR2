// Opt-in A51m R2 / 25G342 AMD H.264 parsed-structure compatibility policy. SPDX-License-Identifier: BSD-3-Clause
#ifndef kern_unfair_h264v2_hpp
#define kern_unfair_h264v2_hpp
#include "kern_unfair_verify.hpp"

namespace UnfairH264V2 {
static constexpr uint64_t HeaderOffset = 0x0C57C000;
static constexpr uint64_t PageOffset = 0x0C57D000;
static constexpr uint64_t BlockOffset = 0x0C57C000;
static constexpr size_t PageSize = 4096;
static constexpr size_t PagePatchOffset = 0x4DC;
static constexpr size_t BlockPatchOffset = 0x14DC;
static constexpr uint8_t DriverUUID[16] = {
    0xcc,0x4f,0xcc,0x4c,0xc6,0x70,0x33,0x59,0xa6,0x82,0xbc,0xba,0xea,0x94,0x52,0x14
};
static constexpr uint8_t HeaderDigest[32] = {
    0xed,0x5d,0x74,0x26,0xa6,0xda,0xb7,0xa8,0x06,0xe2,0xd0,0x66,0xa5,0xca,0xdb,0x1d,0xa0,0xce,0xa5,0xee,0x65,0x46,0xe6,0x36,0xd2,0x86,0xe4,0xf1,0xbe,0x8e,0xd9,0x05
};
static constexpr uint8_t PageDigest[32] = {
    0xbf,0x14,0xaf,0x2e,0x8d,0x38,0x02,0xe6,0x57,0xf8,0x33,0xac,0xef,0xa7,0x21,0xe5,0x09,0xef,0xfb,0x1e,0xaa,0x63,0x3d,0x06,0x32,0xfa,0x16,0x3a,0x8e,0x2d,0xda,0x22
};
static constexpr uint8_t BlockDigest[32] = {
    0x6b,0xe6,0x3f,0x9e,0x75,0x5b,0xc8,0xb4,0x8e,0x3b,0xd5,0x94,0x01,0xac,0xef,0xdb,0x50,0x69,0x01,0x98,0x03,0xfd,0x01,0x13,0x21,0x95,0xb6,0xe6,0x99,0xec,0x77,0xd6
};
// notb %bl -> xorb %bl,%bl in AVFQTX_GetMaxParsedStructureVersion.
// Preserve the native error check and version-2 result. Do not change decoder
// selection, content authorization, key handling or the downstream parser.
static constexpr uint8_t Original[2] = {
    0xf6,0xd3
};
static constexpr uint8_t Replacement[2] = {
    0x30,0xdb
};
inline bool deviceEligible(size_t externalCount, uint32_t vendor, uint32_t device,
    uint32_t subVendor, uint32_t subDevice) {
    return externalCount == 1 && vendor == 0x1002 && device == 0x731f &&
        subVendor == 0x1028 && subDevice == 0x099d;
}
inline bool pathEligible(const char *path) {
    return path && (!strcmp(path, "/System/Library/dyld/dyld_shared_cache_x86_64h.02") ||
        !strcmp(path, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02"));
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
        !memcmp(page + 0xA48, DriverUUID, sizeof(DriverUUID)) &&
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
    // Exact two-byte compatibility edit after whole-page attestation.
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
