// A51m R2 internal display DRM policy. SPDX-License-Identifier: BSD-3-Clause
#ifndef kern_unfair_drm_hpp
#define kern_unfair_drm_hpp
#include <stdint.h>
#include <stddef.h>
#include <string.h>
namespace UnfairDRM {
static constexpr uint8_t UUID[16] = {0xf5,0x27,0xf5,0x01,0xcd,0x46,0x34,0xd0,0xae,0xb3,0xc8,0xe5,0xc8,0xad,0xf2,0xc8};
struct Fingerprint { const char *symbol; size_t size; size_t returnOffset; uint8_t digest[32]; };
static constexpr size_t CallerCount=5;
static constexpr size_t FunctionCount=6;
static constexpr size_t FeatureIndex=5;
static constexpr Fingerprint Functions[] = {
    {"__ZN27AMDRadeonX6000_AmdHdcpProxy14initializeHdcpEP10IOWorkLoop", 200, 0x9b, {0xc5,0x51,0xa1,0x9a,0xe1,0xc1,0xa4,0x7c,0x20,0xa2,0xbd,0xcd,0xc1,0xa3,0x8d,0x82,0xc5,0x70,0xdd,0x85,0x2e,0x2f,0x21,0x2f,0x17,0x2c,0x85,0xad,0x9c,0x44,0xa1,0x47}},
    {"__ZN27AMDRadeonX6000_AmdHdcpProxy13updateCPLevelEt", 190, 0x86, {0x8d,0xbc,0xba,0xa0,0x3e,0x25,0xe3,0x35,0x11,0x5b,0xb1,0xb9,0x42,0xbc,0xc2,0xdf,0xdf,0xf6,0xcc,0x23,0x82,0xc4,0x31,0x08,0xa1,0xe5,0x23,0xec,0x3f,0xeb,0x9c,0x6b}},
    {"__ZN27AMDRadeonX6000_AmdHdcpProxy11programHdcpEP16AmdFbDisplayPathb", 548, 0x5f, {0x9c,0x65,0x3f,0xc5,0xaa,0xfe,0xd9,0x6a,0x0a,0xb7,0xe6,0x55,0xea,0x26,0xac,0x4e,0x2b,0x90,0x79,0x55,0xd9,0x06,0x6c,0x34,0xa8,0xc2,0xe0,0x26,0xdb,0x6d,0x9a,0xe9}},
    {"__ZN26AMDRadeonX6000_AmdHdcp1Lib10initializeEb", 476, 0x31, {0xe7,0xf9,0x8b,0x4f,0x57,0x5d,0x7d,0x40,0xc4,0x98,0x1c,0x17,0xd5,0xb5,0xb0,0xfa,0xa6,0xab,0x91,0x5d,0x8c,0x0e,0xf2,0x55,0xb3,0x57,0x99,0xfb,0xb3,0xa5,0xb4,0xb1}},
    {"__ZN26AMDRadeonX6000_AmdHdcp2Lib13prepareHeaderEb", 366, 0xdd, {0x74,0x47,0xc8,0xe5,0x3f,0xd4,0xb8,0x6e,0xbd,0x43,0x42,0x63,0x93,0x50,0x9a,0xda,0x0f,0x2c,0x42,0x3a,0xba,0xbf,0x06,0xe6,0x25,0xf0,0xe7,0x7a,0xa1,0xac,0xa5,0xd5}},
    {"__ZNK22AMDRadeonX6000_AmdLink10getFeatureE14AmdLinkFeature", 262, 0x0, {0x53,0x27,0xb5,0x00,0x17,0xde,0x8a,0x2c,0xc9,0xef,0xbb,0x72,0x1a,0x3e,0x1d,0x27,0x6e,0xef,0x0c,0x40,0x19,0xe6,0x8b,0xb8,0x36,0x9c,0x82,0xfe,0xa0,0x63,0xb5,0x91}},
};
static constexpr const char *LinkVtable = "__ZTV22AMDRadeonX6000_AmdLink";
// Five exact native return PCs, not a caller range or a global Fixed flag.
inline bool callerEligible(uintptr_t caller, const uintptr_t *sites) {
    if (!caller || !sites) return false;
    for (size_t i=0;i<CallerCount;++i) if (caller==sites[i]) return true;
    return false;
}
inline bool overrideFixed(bool enabled, uint32_t feature, uintptr_t caller,
    const uintptr_t *sites, uint64_t nativeResult, bool exactClass,
    uint32_t index, uint8_t connector, uint64_t builtin, uint64_t internal) {
    return enabled && feature == 13 && nativeResult == 0 && callerEligible(caller, sites) &&
        exactClass && index == 0 && connector == 20 && builtin == 1 && internal == 1;
}
// Shared by the live hook and native-instruction fixture. Read-only link view.
template <typename Original>
uint64_t getFeature(Original original, bool enabled, uintptr_t expectedVtable,
    const uintptr_t *sites, void *link, uint32_t feature, uintptr_t caller, bool &changed) {
    changed=false;
    uint64_t result=original(link,feature);
    if (!enabled || feature!=13 || result!=0 || !link || !callerEligible(caller,sites)) return result;
    auto bytes=static_cast<const uint8_t *>(link);
    uintptr_t table; uint32_t index;
    memcpy(&table,bytes,sizeof(table));
    if (!expectedVtable || table!=expectedVtable) return result;
    memcpy(&index,bytes+0x18,sizeof(index));
    if (index!=0 || bytes[0x1c]!=20) return result;
    if (!overrideFixed(true,feature,caller,sites,result,true,index,bytes[0x1c],
        original(link,12),original(link,15))) return result;
    changed=true;
    return 1;
}
// Bounded Mach-O UUID validation; unknown images retain native behavior.
inline bool imageMatches(const uint8_t *base, size_t size) {
    if (!base || size < 32) return false;
    uint32_t magic, commands, bytes;
    memcpy(&magic, base, 4); memcpy(&commands, base+16, 4); memcpy(&bytes, base+20, 4);
    if (magic != 0xfeedfacf || bytes > size-32 || commands > bytes/8) return false;
    size_t cursor=32, end=32+bytes; unsigned matches=0;
    for (uint32_t i=0; i<commands; ++i) {
        if (end-cursor < 8) return false;
        uint32_t command, length; memcpy(&command,base+cursor,4);memcpy(&length,base+cursor+4,4);
        if (length < 8 || length > end-cursor) return false;
        if (command == 0x1b) {
            if (length != 24 || memcmp(base+cursor+8,UUID,16)) return false;
            ++matches;
        }
        cursor += length;
    }
    return cursor == end && matches == 1;
}
template <typename Hash>
inline bool functionMatches(const uint8_t *code, size_t size, size_t index, Hash hash) {
    if (!code || index >= FunctionCount || size != Functions[index].size) return false;
    uint8_t digest[32]; hash(code,size,digest);
    return !memcmp(digest,Functions[index].digest,32);
}
}
#endif
