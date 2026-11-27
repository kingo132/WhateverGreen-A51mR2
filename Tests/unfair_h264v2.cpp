#include "../WhateverGreen/kern_unfair_h264v2.hpp"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <vector>

using Page = std::array<uint8_t, 4096>;
using Block = std::array<uint8_t, UnfairVerify::BlockSize>;

static std::array<uint8_t, UnfairH264V2::FunctionSize> makeFunction(bool replacement=false) {
    std::array<uint8_t, UnfairH264V2::FunctionSize> fn{};
    memcpy(fn.data(), UnfairH264V2::OriginalFunction, fn.size());
    // Different relocations must not affect the semantic match.
    for (size_t i=0; i<fn.size(); ++i)
        if (!UnfairH264V2::FunctionMask[i]) fn[i]=static_cast<uint8_t>(i*37+11);
    if (replacement) memcpy(fn.data()+UnfairH264V2::OpcodeOffset,
        UnfairH264V2::ReplacementOpcode, sizeof(UnfairH264V2::ReplacementOpcode));
    return fn;
}

static void nativeNegotiation() {
    using Fn=int(*)(int,bool);
    auto a=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0));
    assert(a!=MAP_FAILED);
    auto relocate=[&](size_t base,bool replacement) {
        auto fn=makeFunction(replacement);memcpy(a+base,fn.data(),fn.size());
        auto disp=[&](size_t operand,size_t next,size_t target) {
            int32_t d=static_cast<int32_t>(target-base-next);memcpy(a+base+operand,&d,4);
        };
        disp(13,17,4096); disp(20,24,0x300); disp(25,29,0x300);
        disp(31,36,4097); disp(53,58,4098);
    };
    relocate(0x100,false);relocate(0x200,true);a[0x300]=0xc3;
    assert(mprotect(a,4096,PROT_READ|PROT_EXEC)==0);
    auto original=reinterpret_cast<Fn>(a+0x100),fixed=reinterpret_cast<Fn>(a+0x200);
    unsigned cases=0;
    for(unsigned generation=0;generation<256;generation++)
        for(unsigned error=0;error<2;error++)for(bool second:{false,true}) {
            a[4097]=static_cast<uint8_t>(generation);a[4098]=static_cast<uint8_t>(error);
            int expected=error?-1:(!second && generation!=255)?4:2;
            assert(original(0,second)==expected);
            assert(fixed(0,second)==(error?-1:2));
            assert(a[4097]==generation && a[4098]==error);++cases;
        }
    assert(munmap(a,8192)==0);
    printf("PASS native negotiation: %u generation/argument/error combinations\n",cases);
}

int main() {
    auto fn=makeFunction();
	assert(UnfairH264V2::pathEligible("/System/Library/dyld/dyld_shared_cache_x86_64h"));
	assert(UnfairH264V2::pathEligible("/System/Library/dyld/dyld_shared_cache_x86_64h.19"));
	assert(UnfairH264V2::pathEligible("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02"));
	assert(!UnfairH264V2::pathEligible("/tmp/dyld_shared_cache_x86_64h.02"));
	assert(!UnfairH264V2::pathEligible("/System/Library/dyld/dyld_shared_cache_x86_64h.atlas"));
    assert(UnfairH264V2::functionMatches(fn.data(),false));
    for(size_t i=0;i<fn.size();++i) {
        auto changed=fn;changed[i]^=0x5a;
        bool opcode=i==UnfairH264V2::OpcodeOffset || i==UnfairH264V2::OpcodeOffset+1;
        assert(UnfairH264V2::functionMatches(changed.data(),false)==
            (!UnfairH264V2::FunctionMask[i] && !opcode));
    }
    assert(UnfairH264V2::deviceEligible(1,0x1002,0x731f,0x1028,0x099d));
    for(unsigned field=0;field<5;field++) {
        uint32_t v[]={1,0x1002,0x731f,0x1028,0x099d};v[field]^=1;
        assert(!UnfairH264V2::deviceEligible(v[0],v[1],v[2],v[3],v[4]));
    }

    for(size_t location:{size_t(0),size_t(19),size_t(2048),size_t(4096-fn.size())}) {
        Page page{};memcpy(page.data()+location,fn.data(),fn.size());Page original=page;
        size_t opcodeOffset;
        assert(UnfairH264V2::patchPage(page.data(),page.size(),opcodeOffset));
        assert(opcodeOffset==location+UnfairH264V2::OpcodeOffset);
        for(size_t i=0;i<page.size();++i) if(page[i]!=original[i])
            assert(i==opcodeOffset || i==opcodeOffset+1);
        assert(!UnfairH264V2::patchPage(page.data(),page.size(),opcodeOffset));
    }
    Page duplicate{};memcpy(duplicate.data()+100,fn.data(),fn.size());
    memcpy(duplicate.data()+1000,fn.data(),fn.size());Page duplicateOriginal=duplicate;size_t ignored;
    assert(!UnfairH264V2::patchPage(duplicate.data(),duplicate.size(),ignored));
    assert(duplicate==duplicateOriginal);

    constexpr size_t functionOffset=7311;
    Block original{};for(size_t i=0;i<original.size();++i)original[i]=static_cast<uint8_t>(i*17);
    memcpy(original.data()+functionOffset,fn.data(),fn.size());
    Block modified=original;memcpy(modified.data()+functionOffset+UnfairH264V2::OpcodeOffset,
        UnfairH264V2::ReplacementOpcode,sizeof(UnfairH264V2::ReplacementOpcode));
    UnfairVerify::ScratchPool pool;bool copied=false;int calls=0;
    auto signedVerifier=[&](uint8_t *bytes){calls++;return memcmp(bytes,original.data(),original.size())?94:0;};
    assert(UnfairH264V2::verify(pool,true,modified.data(),functionOffset+UnfairH264V2::OpcodeOffset,
        signedVerifier,copied)==0 && copied && calls==1);
    for(size_t i=0;i<modified.size();++i) {
        Block damaged=modified;damaged[i]^=1;calls=0;
        assert(UnfairH264V2::verify(pool,true,damaged.data(),functionOffset+UnfairH264V2::OpcodeOffset,
            signedVerifier,copied)==94 && calls==1);
    }
    calls=0;assert(UnfairH264V2::verify(pool,false,modified.data(),functionOffset+UnfairH264V2::OpcodeOffset,
        signedVerifier,copied)==94 && !copied && calls==1);
    std::vector<UnfairVerify::ScratchPool::Slot*> held;
    for(unsigned i=0;i<UnfairVerify::ScratchPool::Count;i++){auto slot=pool.acquire();assert(slot);held.push_back(slot);}
    calls=0;assert(UnfairH264V2::verify(pool,true,modified.data(),functionOffset+UnfairH264V2::OpcodeOffset,
        signedVerifier,copied)==94 && !copied && calls==1);
    for(auto slot:held)pool.release(slot);

    nativeNegotiation();
    printf("PASS H264v2: location-independent masked signature, duplicate rejection, exact two-byte edit, 16384 corruption cases, verifier preservation and exhaustion\n");
}
