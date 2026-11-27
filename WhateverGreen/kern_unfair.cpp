//
//  kern_unfair.cpp
//  WhateverGreen
//
//  Copyright © 2021 vit9696. All rights reserved.
//

#include "kern_unfair.hpp"
#include "kern_weg.hpp"
#include "kern_unfair_verify.hpp"
#include "kern_unfair_avc.hpp"
#include "kern_unfair_h264v2.hpp"
#include "kern_unfair_drm.hpp"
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
static const char *drmFramebufferPaths[] { "/System/Library/Extensions/AMDRadeonX6000Framebuffer.kext/Contents/MacOS/AMDRadeonX6000Framebuffer" };
static KernelPatcher::KextInfo drmFramebuffer { "com.apple.kext.AMDRadeonX6000Framebuffer", drmFramebufferPaths, 1, {}, {}, KernelPatcher::KextInfo::Unloaded };
uint32_t drmLogCount {0};
UnfairVerify::ScratchPool verifyScratch;
uint32_t verifyLogCount {0};
uint32_t h264v2PatchLogCount {0};
uint32_t h264v2VerifyLogCount {0};
uint32_t avcPatchLogCount {0};
uint32_t avcVerifyLogCount {0};
}

void UNFAIR::hashBytes(const uint8_t *bytes, size_t length, uint8_t *digest) {
	SHA256_CTX ctx;
	FunctionCast(SHA256_Init, callbackUNFAIR->sha256Init)(&ctx);
	FunctionCast(SHA256_Update, callbackUNFAIR->sha256Update)(&ctx, bytes, length);
	FunctionCast(SHA256_Final, callbackUNFAIR->sha256Final)(digest, &ctx);
}

int UNFAIR::vnopVerify(vnode *vp, off_t offset, uint8_t *buf, size_t size,
	size_t *blockSize, void **verifyContext, uint32_t flags, void *context, void *kind) {
	auto original = [&](uint8_t *bytes) {
		return FunctionCast(vnopVerify, callbackUNFAIR->orgVnopVerify)(vp, offset, bytes, size,
			blockSize, verifyContext, flags, context, kind);
	};
	bool h264v2Scope = callbackUNFAIR->h264v2Enabled &&
		__atomic_load_n(&callbackUNFAIR->h264v2TargetReady, __ATOMIC_ACQUIRE) == 2 &&
		offset >= 0 && static_cast<uint64_t>(offset) ==
			__atomic_load_n(&callbackUNFAIR->h264v2BlockOffset, __ATOMIC_RELAXED);
	// Fast reject before vn_getpath. Only the decmpfs non-context data call
	// observed in this kernel is supported, never a block-size query.
	if (!vp || !buf ||
		(offset != static_cast<off_t>(UnfairVerify::BlockOffset) &&
		 !(callbackUNFAIR->avcEnabled && offset == static_cast<off_t>(UnfairAVC::BlockOffset)) &&
		 !h264v2Scope) ||
		size != UnfairVerify::BlockSize || !blockSize || verifyContext || flags || context || kind)
		return original(buf);
	char path[PATH_MAX];
	int pathlen = sizeof(path);
	if (vn_getpath(vp, path, &pathlen))
		return original(buf);
	bool usedCopy;
    if (h264v2Scope && UnfairH264V2::pathEligible(path)) {
		size_t opcodeOffset = __atomic_load_n(&callbackUNFAIR->h264v2OpcodeOffset, __ATOMIC_RELAXED);
        int result = UnfairH264V2::verify(verifyScratch, true, buf, opcodeOffset, original, usedCopy);
        if (usedCopy && __atomic_fetch_add(&h264v2VerifyLogCount, 1, __ATOMIC_RELAXED) < 8)
            SYSLOG("unfair", "A51m H264 v2 verification copy: original verifier returned %d", result);
        return result;
    }
	if (callbackUNFAIR->avcEnabled && UnfairAVC::eligible(path, static_cast<uint64_t>(offset), size, flags, true)) {
		int result = UnfairAVC::verify(verifyScratch, true, buf, hashBytes, original, usedCopy);
		if (usedCopy && __atomic_fetch_add(&avcVerifyLogCount, 1, __ATOMIC_RELAXED) < 8)
			SYSLOG("unfair", "A51m AVC verification copy: original verifier returned %d", result);
		return result;
	}
	int result = UnfairVerify::verify(verifyScratch,
		UnfairVerify::eligible(path, static_cast<uint64_t>(offset), size, flags, true),
		buf, hashBytes, original, usedCopy);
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
    if (checkKernelArgument("-unfairgvadrmfix")) {
        // Own callback: registering this image must not enable RAD's optional
        // legacy backlight hooks (applbkl=0 uses the separate backlight kext).
        auto result = lilu.onKextLoad(&drmFramebuffer, 1,
            [](void *user, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
                static_cast<UNFAIR *>(user)->processDrmKext(patcher,index,address,size);
            }, this);
        drmRequested = result == LiluAPI::Error::NoError;
        if (!drmRequested) SYSLOG("unfair", "A51m DRM callback unavailable; native policy retained");
    }
}

void UNFAIR::deinit() {

}

void UNFAIR::csValidatePage(vnode *vp, memory_object_t pager, memory_object_offset_t page_offset, const void *data, int *validated_p, int *tainted_p, int *nx_p) {
	FunctionCast(csValidatePage, callbackUNFAIR->orgCsValidatePage)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);

	char path[PATH_MAX];
	int pathlen = PATH_MAX;
	if (vn_getpath(vp, path, &pathlen) == 0) {
		if (callbackUNFAIR->h264v2Enabled && validated_p && *validated_p && tainted_p && !*tainted_p &&
			UnfairH264V2::pathEligible(path)) {
			auto bytes = static_cast<uint8_t *>(const_cast<void *>(data));
			size_t functionOffset = UnfairH264V2::InvalidOffset;
			uint32_t targetState = __atomic_load_n(&callbackUNFAIR->h264v2TargetReady, __ATOMIC_ACQUIRE);
			if (targetState == 2) {
				uint64_t blockOffset = __atomic_load_n(&callbackUNFAIR->h264v2BlockOffset, __ATOMIC_RELAXED);
				size_t opcodeOffset = __atomic_load_n(&callbackUNFAIR->h264v2OpcodeOffset, __ATOMIC_RELAXED);
				uint64_t targetPage = blockOffset + (opcodeOffset / PAGE_SIZE) * PAGE_SIZE;
				size_t pageOpcodeOffset = opcodeOffset % PAGE_SIZE;
				if (static_cast<uint64_t>(page_offset) == targetPage &&
					pageOpcodeOffset >= UnfairH264V2::OpcodeOffset)
					functionOffset = pageOpcodeOffset - UnfairH264V2::OpcodeOffset;
			} else if (targetState == 0) {
				functionOffset = UnfairH264V2::findUnique(bytes, PAGE_SIZE, false);
			}
			if (functionOffset != UnfairH264V2::InvalidOffset &&
				functionOffset + UnfairH264V2::FunctionSize <= PAGE_SIZE &&
				UnfairH264V2::functionMatches(bytes + functionOffset, false)) {
				uint64_t blockOffset = static_cast<uint64_t>(page_offset) &
					~static_cast<uint64_t>(UnfairVerify::BlockSize - 1);
				size_t opcodeOffset = static_cast<size_t>(page_offset - blockOffset) +
					functionOffset + UnfairH264V2::OpcodeOffset;
				uint32_t state = __atomic_load_n(&callbackUNFAIR->h264v2TargetReady, __ATOMIC_ACQUIRE);
				if (state == 0) {
					uint32_t expected = 0;
					if (__atomic_compare_exchange_n(&callbackUNFAIR->h264v2TargetReady, &expected, 1,
						false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
						__atomic_store_n(&callbackUNFAIR->h264v2BlockOffset, blockOffset, __ATOMIC_RELAXED);
						__atomic_store_n(&callbackUNFAIR->h264v2OpcodeOffset, opcodeOffset, __ATOMIC_RELAXED);
						__atomic_store_n(&callbackUNFAIR->h264v2TargetReady, 2, __ATOMIC_RELEASE);
						state = 2;
					} else {
						state = expected;
					}
				}
				if (state == 2 && blockOffset == __atomic_load_n(&callbackUNFAIR->h264v2BlockOffset, __ATOMIC_RELAXED) &&
					opcodeOffset == __atomic_load_n(&callbackUNFAIR->h264v2OpcodeOffset, __ATOMIC_RELAXED)) {
					memcpy(bytes + functionOffset + UnfairH264V2::OpcodeOffset,
						UnfairH264V2::ReplacementOpcode, sizeof(UnfairH264V2::ReplacementOpcode));
					if (__atomic_fetch_add(&h264v2PatchLogCount, 1, __ATOMIC_RELAXED) < 8)
						SYSLOG("unfair", "A51m H264 v2 semantic signature applied at dynamic cache offset 0x%llx",
							static_cast<unsigned long long>(page_offset + functionOffset));
				} else if (state == 2) {
					SYSLOG("unfair", "A51m H264 v2 duplicate semantic signature rejected; native behavior retained");
				}
			}
		}
		// The new AVC policy is enabled only after the exact-copy verifier is
		// installed. Header and data pages each need an independent fingerprint.
		if (callbackUNFAIR->avcEnabled && validated_p && *validated_p && tainted_p && !*tainted_p) {
			if (UnfairAVC::attestHeader(path, page_offset, static_cast<const uint8_t *>(data), PAGE_SIZE, hashBytes)) {
				if (__atomic_exchange_n(&callbackUNFAIR->avcHeaderVerified, 1, __ATOMIC_RELEASE) == 0)
					SYSLOG("unfair", "A51m AVC driver header fingerprint verified");
			}
			if (UnfairAVC::patchPage(true,
				__atomic_load_n(&callbackUNFAIR->avcHeaderVerified, __ATOMIC_ACQUIRE) != 0,
				true, path, page_offset, static_cast<uint8_t *>(const_cast<void *>(data)), PAGE_SIZE, hashBytes) &&
				__atomic_fetch_add(&avcPatchLogCount, 1, __ATOMIC_RELAXED) < 8)
				SYSLOG("unfair", "A51m AVC limits applied: height 2560, area 9830400");
		}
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
			getKernelVersion() == KernelVersion::Tahoe) {
			sha256Init = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Init");
			patcher.clearError();
			sha256Update = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Update");
			patcher.clearError();
			sha256Final = patcher.solveSymbol(KernelPatcher::KernelID, "_SHA256_Final");
			patcher.clearError();
			KernelPatcher::RouteRequest route("_VNOP_VERIFY", vnopVerify, orgVnopVerify);
			if (sha256Init && sha256Update && sha256Final &&
				patcher.routeMultipleLong(KernelPatcher::KernelID, &route, 1)) {
				verificationReady = true;
				SYSLOG("unfair", "A51m verify-copy support armed for macOS 26 dynamic signatures");
			} else {
				SYSLOG("unfair", "A51m verify-copy experiment unavailable; original behavior retained");
				patcher.clearError();
			}
		} else {
			SYSLOG("unfair", "A51m verify-copy support requires macOS 26 and unfairgva=4");
		}
	}

	if (checkKernelArgument("-unfairgvaavcfix")) {
		uint32_t vendor=0, device=0, subVendor=0, subDevice=0;
		if (info->videoExternal.size() == 1) {
			auto gpu = info->videoExternal[0].video;
			WIOKit::getOSDataValue(gpu, "vendor-id", vendor);
			WIOKit::getOSDataValue(gpu, "device-id", device);
			WIOKit::getOSDataValue(gpu, "subsystem-vendor-id", subVendor);
			WIOKit::getOSDataValue(gpu, "subsystem-id", subDevice);
		}
		avcEnabled = verificationReady && unfairGva == UnfairCustomAppleGvaBoardId &&
			getKernelVersion() == KernelVersion::Tahoe && getKernelMinorVersion() == 6 &&
			UnfairAVC::deviceEligible(info->videoExternal.size(), vendor, device, subVendor, subDevice);
		if (avcEnabled)
			SYSLOG("unfair", "A51m AVC policy armed; waiting for exact 25G342 driver pages");
		else
			SYSLOG("unfair", "A51m AVC policy disabled: requires exact Dell 5700M, Darwin 25.6, unfairgva=4 and active verify-copy hook");
	}

    if (checkKernelArgument("-unfairgvah264v2")) {
        uint32_t vendor=0, device=0, subVendor=0, subDevice=0, intelVendor=0;
        if (info->videoExternal.size() == 1) {
            auto gpu=info->videoExternal[0].video;
            WIOKit::getOSDataValue(gpu,"vendor-id",vendor);
            WIOKit::getOSDataValue(gpu,"device-id",device);
            WIOKit::getOSDataValue(gpu,"subsystem-vendor-id",subVendor);
            WIOKit::getOSDataValue(gpu,"subsystem-id",subDevice);
        }
        if (info->videoBuiltin) WIOKit::getOSDataValue(info->videoBuiltin,"vendor-id",intelVendor);
        h264v2Enabled=verificationReady && unfairGva == 4 && intelVendor == 0x8086 &&
			getKernelVersion() == KernelVersion::Tahoe &&
            UnfairH264V2::deviceEligible(info->videoExternal.size(),vendor,device,subVendor,subDevice);
        SYSLOG("unfair", "A51m H264 v2 policy %s; masked AppleGVA function signature required at runtime",
			h264v2Enabled ? "eligible for all macOS 26 minors" : "disabled");
    }

    if (drmRequested) {
        uint32_t vendor=0, device=0, subVendor=0, subDevice=0, builtin=0, legacyBacklight=0;
        bool fixedPresent=true;
        if (info->videoExternal.size() == 1) {
            auto gpu=info->videoExternal[0].video;
            WIOKit::getOSDataValue(gpu,"vendor-id",vendor);
            WIOKit::getOSDataValue(gpu,"device-id",device);
            WIOKit::getOSDataValue(gpu,"subsystem-vendor-id",subVendor);
            WIOKit::getOSDataValue(gpu,"subsystem-id",subDevice);
            WIOKit::getOSDataValue(gpu,"CFG_LINK_BUILT_IN_MAP",builtin);
            fixedPresent=gpu->getProperty("CFG_LINK_FIXED_MAP") != nullptr;
        }
        // Require the explicit independent-backlight setup, not its default.
        bool explicitBacklight=PE_parse_boot_argn("applbkl",&legacyBacklight,sizeof(legacyBacklight));
        drmEnabled=verificationReady && unfairGva == 4 && builtin == 1 && !fixedPresent &&
            explicitBacklight && legacyBacklight == 0 &&
            getKernelVersion() == KernelVersion::Tahoe && getKernelMinorVersion() == 6 &&
            UnfairAVC::deviceEligible(info->videoExternal.size(),vendor,device,subVendor,subDevice);
        SYSLOG("unfair", "A51m DRM policy %s; exact framebuffer attestation still required", drmEnabled ? "eligible" : "disabled");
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


void UNFAIR::processDrmKext(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
    if (!drmEnabled || index != drmFramebuffer.loadIndex || orgDrmGetFeature) return;
    if (!UnfairDRM::imageMatches(reinterpret_cast<const uint8_t *>(address), size)) {
        SYSLOG("unfair", "A51m DRM framebuffer UUID mismatch; native policy retained");
        return;
    }
    mach_vm_address_t functions[UnfairDRM::FunctionCount] {};
    for (size_t i=0;i<UnfairDRM::FunctionCount;++i) {
        const auto &fp=UnfairDRM::Functions[i];
        functions[i]=patcher.solveSymbol(index,fp.symbol);
        if (patcher.getError()!=KernelPatcher::Error::NoError || functions[i]<address ||
            fp.size>size || functions[i]-address>size-fp.size ||
            !UnfairDRM::functionMatches(reinterpret_cast<const uint8_t *>(functions[i]),fp.size,i,hashBytes)) {
            patcher.clearError();
            SYSLOG("unfair", "A51m DRM function %lu fingerprint mismatch; native policy retained", i);
            return;
        }
    }
    auto table=patcher.solveSymbol(index,UnfairDRM::LinkVtable);
    if (!table || patcher.getError()!=KernelPatcher::Error::NoError) {
        patcher.clearError(); return;
    }
    drmLinkVtable=table+2*sizeof(uintptr_t);
    for (size_t i=0;i<UnfairDRM::CallerCount;++i) drmSites[i]=functions[i]+UnfairDRM::Functions[i].returnOffset;
    KernelPatcher::RouteRequest request { UnfairDRM::Functions[UnfairDRM::FeatureIndex].symbol, drmGetFeature, orgDrmGetFeature };
    if (!patcher.routeMultiple(index,&request,1,address,size)) {
        patcher.clearError();
        SYSLOG("unfair", "A51m DRM route failed; no global Fixed flag installed");
        return;
    }
    SYSLOG("unfair", "A51m DRM scoped internal-link policy installed (5 callers); display and backlight policy unchanged");
}

uint64_t UNFAIR::drmGetFeature(void *link, uint32_t feature) {
    auto self=callbackUNFAIR;
    auto caller=reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    auto original=FunctionCast(drmGetFeature,self->orgDrmGetFeature);
    bool changed;
    uint64_t result=UnfairDRM::getFeature(original,self->drmEnabled,self->drmLinkVtable,
        self->drmSites,link,feature,caller,changed);
    if (changed && __atomic_fetch_add(&drmLogCount,1,__ATOMIC_RELAXED)<10) {
        size_t callerIndex=0;
        while (callerIndex<UnfairDRM::CallerCount && caller!=self->drmSites[callerIndex]) ++callerIndex;
        SYSLOG("unfair", "A51m DRM internal eDP fixed policy used only by HDCP caller %lu", callerIndex);
    }
    return result;
}
