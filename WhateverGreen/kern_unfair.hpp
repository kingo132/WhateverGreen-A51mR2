//
//  kern_unfair.hpp
//  WhateverGreen
//
//  Copyright © 2021 vit9696. All rights reserved.
//

#ifndef kern_unfair_hpp
#define kern_unfair_hpp

#include <Headers/kern_patcher.hpp>
#include <Headers/kern_devinfo.hpp>
#include <Headers/kern_cpu.hpp>
#include <Headers/kern_user.hpp>

class UNFAIR {
public:
	void init();
	void deinit();

	/**
	 *  Property patching routine
	 *
	 *  @param patcher  KernelPatcher instance
	 *  @param info     device info
	 */
	void processKernel(KernelPatcher &patcher, DeviceInfo *info);

private:
	/**
	 *  Private self instance for callbacks
	 */
	static UNFAIR *callbackUNFAIR;

	/**
	 *  Disable unfair, based on mode
	 */
	bool disableUnfair {false};

	/**
	 *  GVA bitmask as specified in unfairgva boot argument / property.
	 */
	enum : uint32_t {
		UnfairAllowHardwareDrmStreamDecoderOnOldCpuid = 1,
		UnfairRelaxHdcpRequirements = 2,
		UnfairCustomAppleGvaBoardId = 4,
		UnfairDyldSharedCache = UnfairRelaxHdcpRequirements | UnfairCustomAppleGvaBoardId,
	};

	/**
	 *  Patch rule bitmask (0 means none).
	 */
	uint32_t unfairGva {0};

	/**
	 *  Codesign page validation wrapper used for userspace patching
	 */
	static void csValidatePage(vnode *vp, memory_object_t pager, memory_object_offset_t page_offset, const void *data, int *validated_p, int *tainted_p, int *nx_p);

	/**
	 * Original codesign page validation pointer.
	 */
	mach_vm_address_t orgCsValidatePage {0};

	bool verificationReady {false};
	bool avcEnabled {false};
	bool h264v2Enabled {false};
	// Dynamic signature target state: 0 unknown, 1 being published, 2 ready.
	uint32_t h264v2TargetReady {0};
	uint64_t h264v2BlockOffset {0};
	size_t h264v2OpcodeOffset {0};
    bool drmRequested {false};
    bool drmEnabled {false};
    mach_vm_address_t orgDrmGetFeature {0};
    uintptr_t drmSites[5] {};
    uintptr_t drmLinkVtable {0};
    static uint64_t drmGetFeature(void *link, uint32_t feature) __attribute__((noinline));
    void processDrmKext(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size);
	uint32_t avcHeaderVerified {0};
	static void hashBytes(const uint8_t *bytes, size_t length, uint8_t *digest);

	// Darwin 25 VNOP_VERIFY ABI; the older SDK does not declare this private API.
	static int vnopVerify(vnode *vp, off_t offset, uint8_t *buf, size_t size,
		size_t *blockSize, void **verifyContext, uint32_t flags, void *context, void *kind);
	mach_vm_address_t orgVnopVerify {0};
	// These private kernel symbols are resolved at runtime, not new KPI imports.
	mach_vm_address_t sha256Init {0};
	mach_vm_address_t sha256Update {0};
	mach_vm_address_t sha256Final {0};
};

#endif /* kern_unfair_hpp */
