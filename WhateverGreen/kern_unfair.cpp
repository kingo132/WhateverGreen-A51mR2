//
//  kern_unfair.cpp
//  WhateverGreen
//
//  Copyright © 2021 vit9696. All rights reserved.
//

#include "kern_unfair.hpp"
#include "kern_weg.hpp"
#include "kern_unfair_verify.hpp"
#include <libkern/crypto/sha2.h>

#include <IOKit/IOService.h>
#include <Headers/plugin_start.hpp>
#include <Headers/kern_api.hpp>
#include <Headers/kern_cpu.hpp>
#include <Headers/kern_devinfo.hpp>
#include <Headers/kern_file.hpp>
#include <Headers/kern_iokit.hpp>
#include <Headers/kern_user.hpp>
#include <IOKit/IODeviceTreeSupport.h>

UNFAIR *UNFAIR::callbackUNFAIR;

namespace {
UnfairVerify::ScratchPool verifyScratch;
uint32_t verifyLogCount {0};
}

int UNFAIR::vnopVerify(vnode *vp, off_t offset, uint8_t *buf, size_t size,
	size_t *blockSize, void **verifyContext, uint32_t flags, void *context, void *kind) {
	auto original = [&](uint8_t *bytes) {
		return FunctionCast(vnopVerify, callbackUNFAIR->orgVnopVerify)(vp, offset, bytes, size,
			blockSize, verifyContext, flags, context, kind);
	};
	// Fast reject before vn_getpath. Only the decmpfs non-context data call
	// observed in this kernel is supported, never a block-size query.
	if (!vp || !buf || offset != static_cast<off_t>(UnfairVerify::BlockOffset) ||
		size != UnfairVerify::BlockSize || !blockSize || verifyContext || flags || context || kind)
		return original(buf);
	char path[PATH_MAX];
	int pathlen = sizeof(path);
	if (vn_getpath(vp, path, &pathlen))
		return original(buf);
	auto hash = [](const uint8_t *bytes, size_t length, uint8_t *digest) {
		SHA256_CTX ctx;
		FunctionCast(SHA256_Init, callbackUNFAIR->sha256Init)(&ctx);
		FunctionCast(SHA256_Update, callbackUNFAIR->sha256Update)(&ctx, bytes, length);
		FunctionCast(SHA256_Final, callbackUNFAIR->sha256Final)(digest, &ctx);
	};
	bool usedCopy;
	int result = UnfairVerify::verify(verifyScratch,
		UnfairVerify::eligible(path, static_cast<uint64_t>(offset), size, flags, true),
		buf, hash, original, usedCopy);
	if (usedCopy && __atomic_fetch_add(&verifyLogCount, 1, __ATOMIC_RELAXED) < 8)
		SYSLOG("unfair", "A51m verify-copy experiment: original verifier returned %d", result);
	return result;
}

void UNFAIR::init() {
	callbackUNFAIR = this;

	disableUnfair = !(lilu.getRunMode() & LiluAPI::RunningNormal);
	disableUnfair |= checkKernelArgument("-unfairoff");

	if (disableUnfair)
		return;
}

void UNFAIR::deinit() {

}

void UNFAIR::csValidatePage(vnode *vp, memory_object_t pager, memory_object_offset_t page_offset, const void *data, int *validated_p, int *tainted_p, int *nx_p) {
	FunctionCast(csValidatePage, callbackUNFAIR->orgCsValidatePage)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);

	char path[PATH_MAX];
	int pathlen = PATH_MAX;
	if (vn_getpath(vp, path, &pathlen) == 0) {
		//DBGLOG("unfair", "csValidatePage %s", path);

		if ((callbackUNFAIR->unfairGva & UnfairDyldSharedCache) != 0 && UserPatcher::matchSharedCachePath(path)) {
			if ((callbackUNFAIR->unfairGva & UnfairRelaxHdcpRequirements) != 0) {
				static const uint8_t find[29] = {
					0x4D, 0x61, 0x63, 0x50, 0x72, 0x6F, 0x35, 0x2C, 0x31, 0x00, 0x4D, 0x61, 0x63, 0x50, 0x72, 0x6F,
					0x36, 0x2C, 0x31, 0x00, 0x49, 0x4F, 0x53, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65
				};
				if (UNLIKELY(KernelPatcher::findAndReplace(const_cast<void *>(data), PAGE_SIZE, find, sizeof(find), BaseDeviceInfo::get().modelIdentifier, 20)))
					DBGLOG("unfair", "patched relaxed drm model");
			}

			if ((callbackUNFAIR->unfairGva & UnfairCustomAppleGvaBoardId) != 0) {
				static const uint8_t find[18] = {
					0x62, 0x6F, 0x61, 0x72, 0x64, 0x2D, 0x69, 0x64, 0x00, 0x68, 0x77, 0x2E, 0x6D, 0x6F, 0x64, 0x65,
					0x6C
				};
				static const uint8_t repl[5] = {
					0x68, 0x77, 0x67, 0x76, 0x61
				};
				if (UNLIKELY(KernelPatcher::findAndReplace(const_cast<void *>(data), PAGE_SIZE, find, sizeof(find), repl, sizeof(repl))))
					DBGLOG("unfair", "patched board-id -> hwgva-id");
			}

		} else if ((callbackUNFAIR->unfairGva & UnfairAllowHardwareDrmStreamDecoderOnOldCpuid) != 0 &&
				   (UNLIKELY(strcmp(path, "/System/Library/PrivateFrameworks/CoreLSKDMSE.framework/Versions/A/CoreLSKDMSE") == 0) ||
				   UNLIKELY(strcmp(path, "/System/Library/PrivateFrameworks/CoreLSKD.framework/Versions/A/CoreLSKD") == 0))) {
			static const uint8_t find[] = {0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2};
			static const uint8_t repl[] = {0xC7, 0xC0, 0xC3, 0x06, 0x03, 0x00, 0x90, 0x90};
			if (UNLIKELY(KernelPatcher::findAndReplace(const_cast<void *>(data), PAGE_SIZE, find, sizeof(find), repl, sizeof(repl))))
				DBGLOG("unfair", "patched streaming cpuid to haswell");
		}
	}
}

void UNFAIR::processKernel(KernelPatcher &patcher, DeviceInfo *info) {
	if (disableUnfair)
		return;

	WEG::getVideoArgument(info, "unfairgva", &unfairGva, sizeof(unfairGva));
	if (unfairGva == 0) {
		DBGLOG("unfair", "disabling unfair gva due to missing boot argument");
		disableUnfair = true;
		return;
	}

	DBGLOG("unfair", "activating with %d bitmask", unfairGva);

	// Disabled unless explicitly selected for a future controlled test. This
	// preserves bit 4's behavior; it is not a generic filesystem error bypass.
	if (checkKernelArgument("-unfairgvaapfsfix")) {
		if (unfairGva == UnfairCustomAppleGvaBoardId &&
			getKernelVersion() == KernelVersion::Tahoe && getKernelMinorVersion() == 6) {
			sha256Init = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Init");
			patcher.clearError();
			sha256Update = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Update");
			patcher.clearError();
			sha256Final = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Final");
			patcher.clearError();
			KernelPatcher::RouteRequest route("_VNOP_VERIFY", vnopVerify, orgVnopVerify);
			if (sha256Init && sha256Update && sha256Final &&
				patcher.routeMultipleLong(KernelPatcher::KernelID, &route, 1))
				SYSLOG("unfair", "A51m verify-copy experiment armed (25G342 block fingerprint)");
			else {
				SYSLOG("unfair", "A51m verify-copy experiment unavailable; original behavior retained");
				patcher.clearError();
			}
		} else {
			SYSLOG("unfair", "A51m verify-copy experiment requires Darwin 25.6 and unfairgva=4");
		}
	}

	if ((unfairGva & UnfairCustomAppleGvaBoardId) != 0) {
		auto entry = IORegistryEntry::fromPath("/", gIODTPlane);
		if (entry) {
			DBGLOG("unfair", "setting hwgva-id to iMacPro1,1");
			entry->setProperty("hwgva-id", const_cast<char *>("Mac-7BA5B2D9E42DDD94"), static_cast<uint32_t>(sizeof("Mac-7BA5B2D9E42DDD94")));
			entry->release();
		} else {
			SYSLOG("shiki", "failed to obtain iodt tree");
			unfairGva &= ~UnfairCustomAppleGvaBoardId;
		}
	}

	KernelPatcher::RouteRequest csRoute("_cs_validate_page", csValidatePage, orgCsValidatePage);
	if (!patcher.routeMultipleLong(KernelPatcher::KernelID, &csRoute, 1)) {
		SYSLOG("unfair", "failed to route cs validation pages");
	}
}
