// Opt-in A51m R2 AMD H.264 parsed-structure compatibility policy. SPDX-License-Identifier: BSD-3-Clause
#ifndef kern_unfair_h264v2_hpp
#define kern_unfair_h264v2_hpp

#include "kern_unfair_verify.hpp"

namespace UnfairH264V2 {
static constexpr size_t FunctionSize = 73;
static constexpr size_t OpcodeOffset = 8;
static constexpr size_t InvalidOffset = static_cast<size_t>(-1);

// Semantic signature of AVFQTX_GetMaxParsedStructureVersion. RIP-relative
// displacements are masked so dyld-cache relayouts and minor OS updates do not
// change the match. All opcodes, control flow and the native -1 error return
// remain part of the signature.
static constexpr uint8_t OriginalFunction[FunctionSize] = {
    0x55,0x48,0x89,0xe5,0x53,0x50,0x89,0xf3,0xf6,0xd3,0x48,0x8d,0x3d,0,0,0,0,
    0x48,0x8d,0x35,0,0,0,0,0xe8,0,0,0,0,0x80,0x3d,0,0,0,0,0xff,0x0f,0x95,
    0xc0,0x20,0xd8,0x0f,0xb6,0xc0,0x8d,0x0c,0x45,0x02,0,0,0,0x80,0x3d,0,0,0,0,
    0x00,0xb8,0xff,0xff,0xff,0xff,0x0f,0x44,0xc1,0x48,0x83,0xc4,0x08,0x5b,0x5d,0xc3
};
static constexpr uint8_t FunctionMask[FunctionSize] = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,
    1,1,1,0,0,0,0,1,0,0,0,0,1,1,0,0,0,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1
};
static constexpr uint8_t OriginalOpcode[2] = {0xf6,0xd3}; // notb %bl
static constexpr uint8_t ReplacementOpcode[2] = {0x30,0xdb}; // xorb %bl,%bl

inline bool pathEligible(const char *path) {
    if (!path) return false;
    static constexpr const char *paths[] = {
        "/System/Library/dyld/dyld_shared_cache_x86_64",
        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64"
    };
    for (auto prefix : paths) {
        size_t length = strlen(prefix);
        if (strncmp(path, prefix, length)) continue;
        const char *suffix = path + length;
        if (*suffix == 'h') ++suffix;
        if (*suffix == '.') {
            ++suffix;
            if (*suffix < '0' || *suffix > '9') continue;
            while (*suffix >= '0' && *suffix <= '9') ++suffix;
        }
        if (*suffix == '\0') return true;
    }
    return false;
}

inline bool deviceEligible(size_t externalCount, uint32_t vendor, uint32_t device,
    uint32_t subVendor, uint32_t subDevice) {
    return externalCount == 1 && vendor == 0x1002 && device == 0x731f &&
        subVendor == 0x1028 && subDevice == 0x099d;
}

inline bool functionMatches(const uint8_t *bytes, bool replacement) {
    if (!bytes) return false;
    for (size_t i = 0; i < FunctionSize; ++i) {
        if (i == OpcodeOffset || i == OpcodeOffset + 1) continue;
        if (FunctionMask[i] && bytes[i] != OriginalFunction[i]) return false;
    }
    return !memcmp(bytes + OpcodeOffset,
        replacement ? ReplacementOpcode : OriginalOpcode, sizeof(OriginalOpcode));
}

inline size_t findUnique(const uint8_t *bytes, size_t size, bool replacement) {
    if (!bytes || size < FunctionSize) return InvalidOffset;
    size_t found = InvalidOffset;
    for (size_t i = 0; i <= size - FunctionSize; ++i) {
        if (bytes[i] != OriginalFunction[0] || bytes[i+1] != OriginalFunction[1]) continue;
        if (functionMatches(bytes + i, replacement)) {
            if (found != InvalidOffset) return InvalidOffset;
            found = i;
        }
    }
    return found;
}

inline bool patchPage(uint8_t *page, size_t size, size_t &opcodeOffset) {
    opcodeOffset = InvalidOffset;
    size_t functionOffset = findUnique(page, size, false);
    if (functionOffset == InvalidOffset) return false;
    opcodeOffset = functionOffset + OpcodeOffset;
    memcpy(page + opcodeOffset, ReplacementOpcode, sizeof(ReplacementOpcode));
    return true;
}

inline bool normalize(const uint8_t *input, uint8_t *scratch, size_t size,
    size_t opcodeOffset) {
    if (!input || !scratch || size != UnfairVerify::BlockSize ||
        opcodeOffset < OpcodeOffset || opcodeOffset + sizeof(ReplacementOpcode) > size)
        return false;
    size_t functionOffset = opcodeOffset - OpcodeOffset;
    if (functionOffset + FunctionSize > size ||
        !functionMatches(input + functionOffset, true)) return false;
    memcpy(scratch, input, size);
    memcpy(scratch + opcodeOffset, OriginalOpcode, sizeof(OriginalOpcode));
    return true;
}

template <typename OriginalVerifier>
int verify(UnfairVerify::ScratchPool &pool, bool inScope, uint8_t *input,
    size_t opcodeOffset, OriginalVerifier original, bool &usedCopy) {
    usedCopy = false;
    if (!inScope || !input) return original(input);
    auto slot = pool.acquire();
    if (!slot) return original(input);
    if (!normalize(input, slot->bytes, UnfairVerify::BlockSize, opcodeOffset)) {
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
