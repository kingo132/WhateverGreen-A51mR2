#include "../WhateverGreen/kern_unfair_h264v2.hpp"
#include <CommonCrypto/CommonDigest.h>
#include <array>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>
#include <sys/mman.h>
using Page = std::array<uint8_t, UnfairH264V2::PageSize>;
using Block = std::array<uint8_t, UnfairVerify::BlockSize>;
static const char *path="/System/Library/dyld/dyld_shared_cache_x86_64h.02";
template <typename T> void read(const std::string &name,T &data) {
    std::ifstream f(name,std::ios::binary); f.read(reinterpret_cast<char *>(data.data()),data.size());
    assert(f.gcount()==static_cast<std::streamsize>(data.size()) && f.peek()==EOF);
}

static void nativeNegotiation(const Page &page,const Page &patched) {
    using Fn=int(*)(int,bool);
    auto a=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0));
    assert(a!=MAP_FAILED);
    constexpr size_t start=0x4d4, length=0x49;
    auto relocate=[&](size_t base,const Page &src) {
        memcpy(a+base,src.data()+start,length);
        auto disp=[&](size_t operand,size_t next,size_t target) {
            int32_t d=static_cast<int32_t>(target-base-next);memcpy(a+base+operand,&d,4);
        };
        disp(13,17,4096);  // dispatch_once token
        disp(20,24,0x300); // detector callback (not called by mock)
        disp(25,29,0x300); // dispatch_once mocked as ret
        disp(31,36,4097);  // detected Intel generation
        disp(53,58,4098);  // native detector error flag
    };
    relocate(0x100,page);relocate(0x200,patched);a[0x300]=0xc3;
    assert(mprotect(a,4096,PROT_READ|PROT_EXEC)==0);
    auto original=reinterpret_cast<Fn>(a+0x100),fixed=reinterpret_cast<Fn>(a+0x200);
    unsigned cases=0;
    for(unsigned generation=0;generation<256;generation++)for(unsigned error=0;error<2;error++)for(bool second:{false,true}) {
        a[4097]=static_cast<uint8_t>(generation);a[4098]=static_cast<uint8_t>(error);
        int expected=error?-1:(!second && generation!=255)?4:2;
        assert(original(0,second)==expected);
        assert(fixed(0,second)==(error?-1:2));
        assert(a[4097]==generation && a[4098]==error);++cases;
    }
    assert(munmap(a,8192)==0);
    printf("PASS native version negotiation: %u generation/argument/error combinations; original error results retained; hardware detection flags unchanged\n",cases);
}

int main(int argc,char **argv) {
    Page header{}, page{}; Block block{};
    bool real=argc==2;
    if(real) {
        read(std::string(argv[1])+"/header.bin",header);
        read(std::string(argv[1])+"/page.bin",page);
        read(std::string(argv[1])+"/block.bin",block);
    } else {
        for(size_t i=0;i<header.size();i++) header[i]=static_cast<uint8_t>(i*29);
        for(size_t i=0;i<block.size();i++) block[i]=static_cast<uint8_t>(i*37);
        memcpy(header.data()+0xA48,UnfairH264V2::DriverUUID,16);
        memcpy(block.data()+UnfairH264V2::BlockPatchOffset,UnfairH264V2::Original,2);
        memcpy(page.data(),block.data()+0x1000,page.size());
    }
    std::array<uint8_t,32> hd{},pd{},bd{};
    CC_SHA256(header.data(),header.size(),hd.data()); CC_SHA256(page.data(),page.size(),pd.data());
    CC_SHA256(block.data(),block.size(),bd.data());
    if(real) {
        assert(!memcmp(hd.data(),UnfairH264V2::HeaderDigest,32));
        assert(!memcmp(pd.data(),UnfairH264V2::PageDigest,32));
        assert(!memcmp(bd.data(),UnfairH264V2::BlockDigest,32));
    }
    // CI lacks copyrighted system fixtures. Translate only three exact synthetic
    // fingerprints; private-fixture mode uses actual SHA-256 without translation.
    auto hash=[&](const uint8_t *b,size_t n,uint8_t *d) {
        CC_SHA256(b,static_cast<CC_LONG>(n),d);
        if(!real) {
            if(n==header.size() && !memcmp(d,hd.data(),32))memcpy(d,UnfairH264V2::HeaderDigest,32);
            else if(n==page.size() && !memcmp(d,pd.data(),32))memcpy(d,UnfairH264V2::PageDigest,32);
            else if(n==block.size() && !memcmp(d,bd.data(),32))memcpy(d,UnfairH264V2::BlockDigest,32);
        }
    };
    assert(UnfairH264V2::deviceEligible(1,0x1002,0x731f,0x1028,0x099d));
    for(unsigned field=0;field<5;field++) {
        uint32_t v[]={1,0x1002,0x731f,0x1028,0x099d};v[field]^=1;
        assert(!UnfairH264V2::deviceEligible(v[0],v[1],v[2],v[3],v[4]));
    }
    assert(UnfairH264V2::attestHeader(path,UnfairH264V2::HeaderOffset,header.data(),header.size(),hash));
    for(size_t i=0;i<header.size();i++) {
        Page damaged=header;damaged[i]^=1;
        assert(!UnfairH264V2::attestHeader(path,UnfairH264V2::HeaderOffset,damaged.data(),damaged.size(),hash));
    }
    auto apply=[&](Page &p,bool enabled,bool attested,bool valid,const char *file,uint64_t off,size_t size) {
        return UnfairH264V2::patchPage(enabled,attested,valid,file,off,p.data(),size,hash);
    };
    Page patched=page;
    assert(apply(patched,true,true,true,path,UnfairH264V2::PageOffset,patched.size()));
    unsigned changes=0;
    for(size_t i=0;i<page.size();i++)if(page[i]!=patched[i]) {
        assert(i==UnfairH264V2::PagePatchOffset || i==UnfairH264V2::PagePatchOffset+1);++changes;
    }
    assert(changes==2);
    if(real)nativeNegotiation(page,patched);
    assert(!apply(patched,true,true,true,path,UnfairH264V2::PageOffset,patched.size()));
    for(unsigned field=0;field<7;field++) {
        Page p=page;
        assert(!apply(p,field!=0,field!=1,field!=2,field==3?"/tmp/dyld_shared_cache_x86_64h.02":path,
            field==4?UnfairH264V2::PageOffset+4096:UnfairH264V2::PageOffset,field==5?4095:field==6?4097:4096));
        assert(p==page);
    }
    for(size_t i=0;i<page.size();i++) {
        Page p=page;p[i]^=1;Page expected=p;
        assert(!apply(p,true,true,true,path,UnfairH264V2::PageOffset,p.size()));assert(p==expected);
    }
    Block modified=block;
    memcpy(modified.data()+0x1000,patched.data(),patched.size());
    UnfairVerify::ScratchPool pool;bool copied;
    for(int error:{0,5,94}) {
        int calls=0;
        int result=UnfairH264V2::verify(pool,true,modified.data(),hash,[&](uint8_t *b){
            calls++;assert(b!=modified.data());assert(!memcmp(b,block.data(),block.size()));return error;
        },copied);
        assert(copied && calls==1 && result==error);
    }
    // Extra corruption must NOT be hidden, even outside the changed 4K page.
    for(size_t i=0;i<modified.size();i++) {
        Block damaged=modified;damaged[i]^=1;Block expected=damaged;int calls=0;
        assert(UnfairH264V2::verify(pool,true,damaged.data(),hash,[&](uint8_t *b){
            calls++;assert(b==damaged.data());return 94;
        },copied)==94 && !copied && calls==1 && damaged==expected);
    }
    for(auto data:{block.data(),static_cast<uint8_t *>(nullptr)})
        assert(UnfairH264V2::verify(pool,true,data,hash,[&](uint8_t *b){assert(b==data);return 5;},copied)==5 && !copied);
    assert(UnfairH264V2::verify(pool,false,modified.data(),hash,[&](uint8_t *b){assert(b==modified.data());return 94;},copied)==94 && !copied);
    assert(UnfairH264V2::eligible(path,UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(UnfairH264V2::eligible("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02",UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairH264V2::eligible(nullptr,UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairH264V2::eligible("/System/Library/dyld/dyld_shared_cache_x86_64h.03",UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairH264V2::eligible(path,UnfairVerify::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairH264V2::eligible(path,UnfairH264V2::BlockOffset,4096,0,true));
    assert(!UnfairH264V2::eligible(path,UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,1,true));
    assert(!UnfairH264V2::eligible(path,UnfairH264V2::BlockOffset,UnfairVerify::BlockSize,0,false));
    std::vector<UnfairVerify::ScratchPool::Slot*> held;
    for(unsigned i=0;i<UnfairVerify::ScratchPool::Count;i++){auto slot=pool.acquire();assert(slot);held.push_back(slot);}
    assert(UnfairH264V2::verify(pool,true,modified.data(),hash,[&](uint8_t *b){assert(b==modified.data());return 94;},copied)==94 && !copied);
    for(auto slot:held)pool.release(slot);
    printf("PASS H264v2 (%s): device/header/page guards, two-byte edit, 24576 corruption cases, exact verification/error preservation, exhaustion\n",real?"real signed 25G342 fixtures":"synthetic fingerprints");
}
