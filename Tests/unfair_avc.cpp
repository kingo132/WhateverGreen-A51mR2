#include "../WhateverGreen/kern_unfair_avc.hpp"
#include <CommonCrypto/CommonDigest.h>
#include <array>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>
using Page = std::array<uint8_t, UnfairAVC::PageSize>;
using Block = std::array<uint8_t, UnfairVerify::BlockSize>;
static const char *path="/System/Library/dyld/dyld_shared_cache_x86_64h.03";
template <typename T> void read(const std::string &name,T &data) {
    std::ifstream f(name,std::ios::binary); f.read(reinterpret_cast<char *>(data.data()),data.size());
    assert(f.gcount()==static_cast<std::streamsize>(data.size()) && f.peek()==EOF);
}
int main(int argc,char **argv) {
    Page header{}, page{}; Block block{};
    bool real=argc==2;
    if(real) {
        read(std::string(argv[1])+"/driver-header.bin",header);
        read(std::string(argv[1])+"/avc-cap-page.bin",page);
        read(std::string(argv[1])+"/avc-cap-block.bin",block);
    } else {
        for(size_t i=0;i<header.size();i++) header[i]=static_cast<uint8_t>(i*29);
        for(size_t i=0;i<block.size();i++) block[i]=static_cast<uint8_t>(i*37);
        memcpy(header.data()+0x640,UnfairAVC::DriverUUID,16);
        memcpy(block.data()+UnfairAVC::BlockPatchOffset,UnfairAVC::Original,32);
        memcpy(page.data(),block.data()+0x3000,page.size());
    }
    std::array<uint8_t,32> hd{},pd{},bd{};
    CC_SHA256(header.data(),header.size(),hd.data()); CC_SHA256(page.data(),page.size(),pd.data());
    CC_SHA256(block.data(),block.size(),bd.data());
    if(real) {
        assert(!memcmp(hd.data(),UnfairAVC::HeaderDigest,32));
        assert(!memcmp(pd.data(),UnfairAVC::PageDigest,32));
        assert(!memcmp(bd.data(),UnfairAVC::BlockDigest,32));
    }
    // CI lacks copyrighted system fixtures. Translate only three exact synthetic
    // fingerprints; private-fixture mode uses actual SHA-256 without translation.
    auto hash=[&](const uint8_t *b,size_t n,uint8_t *d) {
        CC_SHA256(b,static_cast<CC_LONG>(n),d);
        if(!real) {
            if(n==header.size() && !memcmp(d,hd.data(),32))memcpy(d,UnfairAVC::HeaderDigest,32);
            else if(n==page.size() && !memcmp(d,pd.data(),32))memcpy(d,UnfairAVC::PageDigest,32);
            else if(n==block.size() && !memcmp(d,bd.data(),32))memcpy(d,UnfairAVC::BlockDigest,32);
        }
    };
    assert(UnfairAVC::deviceEligible(1,0x1002,0x731f,0x1028,0x099d));
    for(unsigned field=0;field<5;field++) {
        uint32_t v[]={1,0x1002,0x731f,0x1028,0x099d};v[field]^=1;
        assert(!UnfairAVC::deviceEligible(v[0],v[1],v[2],v[3],v[4]));
    }
    assert(UnfairAVC::attestHeader(path,UnfairAVC::HeaderOffset,header.data(),header.size(),hash));
    for(size_t i=0;i<header.size();i++) {
        Page damaged=header;damaged[i]^=1;
        assert(!UnfairAVC::attestHeader(path,UnfairAVC::HeaderOffset,damaged.data(),damaged.size(),hash));
    }
    auto apply=[&](Page &p,bool enabled,bool attested,bool valid,const char *file,uint64_t off,size_t size) {
        return UnfairAVC::patchPage(enabled,attested,valid,file,off,p.data(),size,hash);
    };
    Page patched=page;
    assert(apply(patched,true,true,true,path,UnfairAVC::PageOffset,patched.size()));
    unsigned changes=0;
    for(size_t i=0;i<page.size();i++)if(page[i]!=patched[i]) {
        assert(i==UnfairAVC::PagePatchOffset+2 || i==UnfairAVC::PagePatchOffset+21);++changes;
    }
    assert(changes==2);
    assert(!apply(patched,true,true,true,path,UnfairAVC::PageOffset,patched.size()));
    for(unsigned field=0;field<7;field++) {
        Page p=page;
        assert(!apply(p,field!=0,field!=1,field!=2,field==3?"/tmp/dyld_shared_cache_x86_64h.03":path,
            field==4?UnfairAVC::PageOffset+4096:UnfairAVC::PageOffset,field==5?4095:field==6?4097:4096));
        assert(p==page);
    }
    for(size_t i=0;i<page.size();i++) {
        Page p=page;p[i]^=1;Page expected=p;
        assert(!apply(p,true,true,true,path,UnfairAVC::PageOffset,p.size()));assert(p==expected);
    }
    Block modified=block;
    memcpy(modified.data()+0x3000,patched.data(),patched.size());
    UnfairVerify::ScratchPool pool;bool copied;
    for(int error:{0,5,94}) {
        int calls=0;
        int result=UnfairAVC::verify(pool,true,modified.data(),hash,[&](uint8_t *b){
            calls++;assert(b!=modified.data());assert(!memcmp(b,block.data(),block.size()));return error;
        },copied);
        assert(copied && calls==1 && result==error);
    }
    // Extra corruption must NOT be hidden, even outside the changed 4K page.
    for(size_t i=0;i<modified.size();i++) {
        Block damaged=modified;damaged[i]^=1;Block expected=damaged;int calls=0;
        assert(UnfairAVC::verify(pool,true,damaged.data(),hash,[&](uint8_t *b){
            calls++;assert(b==damaged.data());return 94;
        },copied)==94 && !copied && calls==1 && damaged==expected);
    }
    for(auto data:{block.data(),static_cast<uint8_t *>(nullptr)})
        assert(UnfairAVC::verify(pool,true,data,hash,[&](uint8_t *b){assert(b==data);return 5;},copied)==5 && !copied);
    assert(UnfairAVC::verify(pool,false,modified.data(),hash,[&](uint8_t *b){assert(b==modified.data());return 94;},copied)==94 && !copied);
    assert(UnfairAVC::eligible(path,UnfairAVC::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(UnfairAVC::eligible("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.03",UnfairAVC::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairAVC::eligible(nullptr,UnfairAVC::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairAVC::eligible("/System/Library/dyld/dyld_shared_cache_x86_64h.02",UnfairAVC::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairAVC::eligible(path,UnfairVerify::BlockOffset,UnfairVerify::BlockSize,0,true));
    assert(!UnfairAVC::eligible(path,UnfairAVC::BlockOffset,4096,0,true));
    assert(!UnfairAVC::eligible(path,UnfairAVC::BlockOffset,UnfairVerify::BlockSize,1,true));
    assert(!UnfairAVC::eligible(path,UnfairAVC::BlockOffset,UnfairVerify::BlockSize,0,false));
    std::vector<UnfairVerify::ScratchPool::Slot*> held;
    for(unsigned i=0;i<UnfairVerify::ScratchPool::Count;i++){auto slot=pool.acquire();assert(slot);held.push_back(slot);}
    assert(UnfairAVC::verify(pool,true,modified.data(),hash,[&](uint8_t *b){assert(b==modified.data());return 94;},copied)==94 && !copied);
    for(auto slot:held)pool.release(slot);
    printf("PASS AVC (%s): device/header/page guards, two-byte edit, 24576 corruption cases, exact verification/error preservation, exhaustion\n",real?"real signed 25G342 fixtures":"synthetic fingerprints");
}
