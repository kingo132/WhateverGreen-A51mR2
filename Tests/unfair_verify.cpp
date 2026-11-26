#include "../WhateverGreen/kern_unfair_verify.hpp"
#include <CommonCrypto/CommonDigest.h>
#include <array>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <thread>
#include <vector>

using namespace UnfairVerify;
using Block = std::array<uint8_t, BlockSize>;
static const char *path = "/System/Library/dyld/dyld_shared_cache_x86_64h.02";

int main(int argc, char **argv) {
	Block patched {}, clean {};
	bool realFixture = argc == 2;
	if (realFixture) {
		std::ifstream f(argv[1], std::ios::binary);
		f.read(reinterpret_cast<char *>(patched.data()), patched.size());
		assert(f.gcount() == static_cast<std::streamsize>(patched.size()));
		assert(f.peek() == EOF);
	} else {
		for (size_t i = 0; i < patched.size(); ++i)
			patched[i] = static_cast<uint8_t>(i * 37);
		memcpy(patched.data() + PatchOffset, "hwgva-id\0hw.model", 18);
	}
	clean = patched;
	memcpy(clean.data() + PatchOffset, "board", 5);
	uint8_t cleanDigest[32];
	CC_SHA256(clean.data(), static_cast<CC_LONG>(clean.size()), cleanDigest);
	if (realFixture)
		assert(!memcmp(cleanDigest, OriginalDigest, 32));
	// Without the private Apple fixture, translate only this synthetic block's
	// fingerprint. Real-fixture mode uses SHA-256 without translation.
	auto hash = [&](const uint8_t *bytes, size_t size, uint8_t *digest) {
		CC_SHA256(bytes, static_cast<CC_LONG>(size), digest);
		if (!realFixture && !memcmp(digest, cleanDigest, 32))
			memcpy(digest, OriginalDigest, 32);
	};
	ScratchPool pool;
	bool used;
	for (int error : {0, 5, 94}) {
		int calls = 0;
		auto result = verify(pool, true, patched.data(), hash, [&](uint8_t *data) {
			++calls;
			assert(data != patched.data());
			assert(!memcmp(data, clean.data(), BlockSize));
			assert(!memcmp(patched.data() + PatchOffset, "hwgva", 5));
			return error;
		}, used);
		assert(used && result == error && calls == 1);
	}
	// An additional changed byte anywhere in the group must reach the original
	// verifier unchanged, including bytes in the modified string itself.
	for (size_t i = 0; i < BlockSize; ++i) {
		Block damaged = patched;
		damaged[i] ^= 1;
		int calls = 0;
		int result = verify(pool, true, damaged.data(), hash, [&](uint8_t *data) {
			++calls;
			assert(data == damaged.data());
			return 94;
		}, used);
		assert(!used && result == 94 && calls == 1);
		Block expected = patched;
		expected[i] ^= 1;
		assert(damaged == expected);
	}
	assert(eligible(path, BlockOffset, BlockSize, 0, true));
	assert(eligible("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02", BlockOffset, BlockSize, 0, true));
	assert(!eligible(nullptr, BlockOffset, BlockSize, 0, true));
	assert(!eligible("/tmp/dyld_shared_cache_x86_64h.02", BlockOffset, BlockSize, 0, true));
	assert(!eligible("/System/Library/dyld/dyld_shared_cache_x86_64h.03", BlockOffset, BlockSize, 0, true));
	assert(!eligible(path, BlockOffset + 4096, BlockSize, 0, true));
	assert(!eligible(path, BlockOffset, 4096, 0, true));
	assert(!eligible(path, BlockOffset, BlockSize, 1, true));
	assert(!eligible(path, BlockOffset, BlockSize, 0, false));
	for (auto data : {clean.data(), static_cast<uint8_t *>(nullptr)}) {
		assert(verify(pool, true, data, hash, [&](uint8_t *b) {
			assert(b == data); return 5;
		}, used) == 5 && !used);
	}
	assert(verify(pool, false, patched.data(), hash, [&](uint8_t *b) {
		assert(b == patched.data()); return 94;
	}, used) == 94 && !used);
	std::vector<ScratchPool::Slot *> occupied;
	for (unsigned i = 0; i < ScratchPool::Count; ++i) {
		auto s = pool.acquire(); assert(s); occupied.push_back(s);
	}
	assert(!pool.acquire());
	assert(verify(pool, true, patched.data(), hash, [&](uint8_t *b) {
		assert(b == patched.data()); return 94;
	}, used) == 94 && !used);
	for (auto s : occupied) pool.release(s);
	// Concurrent callbacks cannot share a scratch slot. Exhaustion is allowed
	// to fall back, but may never turn a verifier failure into success.
	std::atomic<unsigned> normalized {0};
	std::vector<std::thread> workers;
	for (unsigned i = 0; i < 16; ++i) workers.emplace_back([&] {
		for (unsigned j = 0; j < 100; ++j) {
			bool copied;
			int result = verify(pool, true, patched.data(), hash, [&](uint8_t *b) {
				if (b != patched.data()) {
					assert(!memcmp(b, clean.data(), BlockSize));
					std::this_thread::yield();
					assert(!memcmp(b, clean.data(), BlockSize));
					++normalized;
				}
				return 94;
			}, copied);
			assert(result == 94);
		}
	});
	for (auto &worker : workers) worker.join();
	assert(normalized > 0);
	for (unsigned i = 0; i < ScratchPool::Count; ++i) assert(pool.acquire());
	printf("PASS (%s): exact normalization, 16384 corruption cases, scope, errors, exhaustion, concurrency\n",
		realFixture ? "real 25G342 SHA-256 fixture" : "synthetic fingerprint adapter");
}
