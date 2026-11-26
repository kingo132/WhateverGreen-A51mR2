// Experimental A51m R2 mitigation. See Manual/A51mR2-UnfairGVA.md.
// SPDX-License-Identifier: BSD-3-Clause
#ifndef kern_unfair_verify_hpp
#define kern_unfair_verify_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace UnfairVerify {
static constexpr size_t BlockSize = 16384;
static constexpr uint64_t BlockOffset = 0x0C64C000;
static constexpr size_t PatchOffset = 0x946;
static constexpr uint8_t OriginalDigest[32] = {
	0x9b,0xe1,0x50,0x3b,0x36,0xee,0x49,0xc9,0xf5,0xee,0x48,0xea,0x6f,0x6d,0x7a,0xd0,
	0xe1,0x89,0xb7,0x84,0xf6,0xf6,0xe6,0xe4,0x41,0x18,0xae,0xa4,0x51,0x5b,0xae,0xcc
};

// Exact paths only, never a suffix match over arbitrary files.
inline bool eligible(const char *path, uint64_t offset, size_t size,
	uint32_t flags, bool simpleContext) {
	return path && offset == BlockOffset && size == BlockSize && flags == 0 && simpleContext &&
		(!strcmp(path, "/System/Library/dyld/dyld_shared_cache_x86_64h.02") ||
		 !strcmp(path, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02"));
}

// Bounded, non-waiting scratch storage: no allocation, large kernel stack,
// sleeping mutex, or vnode/VM lock acquisition on the filesystem call path.
struct ScratchPool {
	static constexpr unsigned Count = 8;
	struct Slot {
		uint32_t busy {0};
		alignas(16) uint8_t bytes[BlockSize] {};
	};
	Slot slots[Count] {};

	Slot *acquire() {
		for (auto &slot : slots) {
			uint32_t expected = 0;
			if (__atomic_compare_exchange_n(&slot.busy, &expected, 1, false,
				__ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
				return &slot;
		}
		return nullptr;
	}

	void release(Slot *slot) {
		__atomic_store_n(&slot->busy, 0, __ATOMIC_RELEASE);
	}
};

// Only the scratch copy is changed. The complete restored block must match
// independently verified original bytes; any additional change rejects it.
template <typename Hash>
bool normalize(const uint8_t *input, uint8_t *scratch, Hash hash) {
	static const char patched[] = "hwgva-id\0hw.model";
	memcpy(scratch, input, BlockSize);
	if (memcmp(scratch + PatchOffset, patched, sizeof(patched)))
		return false;
	memcpy(scratch + PatchOffset, "board", 5);
	uint8_t digest[32];
	hash(scratch, BlockSize, digest);
	return memcmp(digest, OriginalDigest, sizeof(digest)) == 0;
}

// Always call the real verifier exactly once and propagate its result, even
// on the normalized path. In particular, EBADMSG must never be swallowed.
template <typename Hash, typename Original>
int verify(ScratchPool &pool, bool inScope, uint8_t *input, Hash hash,
	Original original, bool &usedCopy) {
	usedCopy = false;
	if (!inScope || !input)
		return original(input);
	auto slot = pool.acquire();
	if (!slot)
		return original(input);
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
