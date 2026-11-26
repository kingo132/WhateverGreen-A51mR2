#include "../WhateverGreen/kern_unfair_drm.hpp"
#include <CommonCrypto/CommonDigest.h>
#include <array>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <sys/mman.h>
static void hash(const uint8_t *p,size_t n,uint8_t *d){CC_SHA256(p,static_cast<CC_LONG>(n),d);}
static std::vector<uint8_t> read(const std::string &p){std::ifstream f(p,std::ios::binary);assert(f);return {std::istreambuf_iterator<char>(f),{}};}
static void unit(){
 uintptr_t sites[]={0x1111,0x2222,0x3333,0x4444,0x5555};
 for(auto pc:sites)assert(UnfairDRM::overrideFixed(true,13,pc,sites,0,true,0,20,1,1));
 for(uintptr_t pc=0;pc<0x10000;++pc)
  assert(UnfairDRM::overrideFixed(true,13,pc,sites,0,true,0,20,1,1)==UnfairDRM::callerEligible(pc,sites));
 assert(!UnfairDRM::overrideFixed(false,13,sites[0],sites,0,true,0,20,1,1));
 for(uint32_t f=0;f<32;++f)if(f!=13)assert(!UnfairDRM::overrideFixed(true,f,sites[0],sites,0,true,0,20,1,1));
 for(auto result:{1ULL,2ULL,~0ULL})assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,result,true,0,20,1,1));
 assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,0,false,0,20,1,1));
 for(uint32_t index=1;index<32;++index)assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,0,true,index,20,1,1));
 for(unsigned conn=0;conn<256;++conn)if(conn!=20)assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,0,true,0,conn,1,1));
 for(auto flag:{0ULL,2ULL,~0ULL}){
  assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,0,true,0,20,flag,1));
  assert(!UnfairDRM::overrideFixed(true,13,sites[0],sites,0,true,0,20,1,flag));
 }
 std::array<uint8_t,56> hdr{};uint32_t fields[]={0xfeedfacf,0x1000007,3,0,1,24,0,0,0x1b,24};
 memcpy(hdr.data(),fields,sizeof(fields));memcpy(hdr.data()+40,UnfairDRM::UUID,16);
 assert(UnfairDRM::imageMatches(hdr.data(),hdr.size()));
 for(size_t n=0;n<hdr.size();++n)assert(!UnfairDRM::imageMatches(hdr.data(),n));
 for(size_t n=40;n<56;++n){auto bad=hdr;bad[n]^=1;assert(!UnfairDRM::imageMatches(bad.data(),bad.size()));}
 for(size_t off:{size_t(0),size_t(16),size_t(20),size_t(36)}){
  auto bad=hdr;uint32_t v=~0U;memcpy(bad.data()+off,&v,4);assert(!UnfairDRM::imageMatches(bad.data(),bad.size()));
 }
 // Foreign caller must not dereference the object beyond the original reader.
 bool changed=true;auto stub=[](void*,uint32_t){return 0ULL;};
 assert(UnfairDRM::getFeature(stub,true,1,sites,reinterpret_cast<void*>(1),13,0xdead,changed)==0 && !changed);
 puts("Policy guards, all caller PCs, invalid values and bounded UUID parsing: PASS");
}
// The following fixture executes signed-image instruction copies in this process
// only. Event registration, controller availability and HDCP hardware are mocks.
using Feature=uint64_t(*)(void*,uint32_t);
static Feature nativeFeature;
static uintptr_t nativeSites[5],expectedVtable;
static bool enabled;
static thread_local unsigned hits[5],authRequests,stateCalls,eventAdds,capabilityReads;
static thread_local bool stateValue;
__attribute__((noinline)) static uint64_t wrappedFeature(void *link,uint32_t feature){
 auto caller=reinterpret_cast<uintptr_t>(__builtin_return_address(0));bool changed;
 auto result=UnfairDRM::getFeature(nativeFeature,enabled,expectedVtable,nativeSites,link,feature,caller,changed);
 if(changed)for(unsigned i=0;i<5;++i)if(caller==nativeSites[i])++hits[i];
 return result;
}
static uint32_t mockAuthVersion(void*){++authRequests;return 0;}
static void mockState(void*,bool value){++stateCalls;stateValue=value;}
static uint32_t mockCapabilities(void*,void*){++capabilityReads;return 1;}
static uint32_t mockZero(void*){return 0;}
static uint32_t mockSignal(void*){return 0x80;}
static bool mockReady(void*){return true;}
static uint64_t mockAdd(void*,void*){++eventAdds;return 0;}
template<class T>static void put(void *b,size_t off,T v){memcpy(static_cast<uint8_t*>(b)+off,&v,sizeof(v));}
template<class T>static T get(const void *b,size_t off){T v;memcpy(&v,static_cast<const uint8_t*>(b)+off,sizeof(v));return v;}
static void jump(uint8_t *b,size_t off,uintptr_t target){b[off]=0x48;b[off+1]=0xb8;put(b,off+2,target);b[off+10]=0xff;b[off+11]=0xe0;}
static void native(const std::string &dir){
 const char *names[]={"Initialize","Update","Program","Lib1","Lib2","Feature"};
 constexpr size_t offsets[]={0x3fa44,0x3fb0c,0x3ff86,0x39dfe,0x5e44,0x45f8a};
 auto arena=static_cast<uint8_t*>(mmap(nullptr,0x50000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0));assert(arena!=MAP_FAILED);
 size_t corrupted=0;
 for(unsigned i=0;i<6;++i){auto b=read(dir+"/"+names[i]+".bin");assert(UnfairDRM::functionMatches(b.data(),b.size(),i,hash));
  for(size_t j=0;j<b.size();++j){b[j]^=1;assert(!UnfairDRM::functionMatches(b.data(),b.size(),i,hash));b[j]^=1;++corrupted;}
  memcpy(arena+offsets[i],b.data(),b.size());
 }
 // Hardware methods are explicit boundaries, never a claimed GPU execution.
 jump(arena,0x3fbca,reinterpret_cast<uintptr_t>(mockAuthVersion));
 jump(arena,0x3fcde,reinterpret_cast<uintptr_t>(mockState));
 jump(arena,0x41904,reinterpret_cast<uintptr_t>(mockZero));
 jump(arena,0x39fda,reinterpret_cast<uintptr_t>(mockCapabilities));
 assert(mprotect(arena,0x50000,PROT_READ|PROT_EXEC)==0);
 nativeFeature=reinterpret_cast<Feature>(arena+offsets[5]);
 for(unsigned i=0;i<5;++i)nativeSites[i]=reinterpret_cast<uintptr_t>(arena+offsets[i]+UnfairDRM::Functions[i].returnOffset);
 using Init=uint32_t(*)(void*,void*);using Update=bool(*)(void*,uint16_t);using Program=uint32_t(*)(void*,void*,bool);
 auto init=reinterpret_cast<Init>(arena+offsets[0]);auto update=reinterpret_cast<Update>(arena+offsets[1]);auto program=reinterpret_cast<Program>(arena+offsets[2]);
 std::array<uint8_t,0x300> vt{};put(vt.data(),0x150,reinterpret_cast<uintptr_t>(wrappedFeature));expectedVtable=reinterpret_cast<uintptr_t>(vt.data());
 put(vt.data(),0x198,reinterpret_cast<uintptr_t>(mockSignal));put(vt.data(),0x230,reinterpret_cast<uintptr_t>(mockZero));put(vt.data(),0x240,reinterpret_cast<uintptr_t>(mockZero));
 std::array<uint8_t,0x200> pvt{};put(pvt.data(),0x190,reinterpret_cast<uintptr_t>(mockZero));put(pvt.data(),0x1e8,reinterpret_cast<uintptr_t>(mockZero));
 std::array<uint8_t,16> mockProxy{};put(mockProxy.data(),0,reinterpret_cast<uintptr_t>(pvt.data()));
 using Lib=uint32_t(*)(void*,bool);auto lib1=reinterpret_cast<Lib>(arena+offsets[3]);auto lib2=reinterpret_cast<Lib>(arena+offsets[4]);
 std::array<uint8_t,0xa10> cvt{};put(cvt.data(),0x9f8,reinterpret_cast<uintptr_t>(mockReady));
 std::array<uint8_t,0x200> wvt{};put(wvt.data(),0x140,reinterpret_cast<uintptr_t>(mockAdd));
 std::array<uint8_t,16> controller{},loop{};put(controller.data(),0,reinterpret_cast<uintptr_t>(cvt.data()));put(loop.data(),0,reinterpret_cast<uintptr_t>(wvt.data()));
 for(unsigned mode=0;mode<5;++mode){
  // old fixed, new scoped internal, unmodified built-in, external, disabled.
  enabled=mode==1 || mode==3;
  std::array<uint8_t,0x100> link{};put(link.data(),0,expectedVtable);put<uint32_t>(link.data(),0x18,mode==3?1:0);
  link[0x1c]=mode==3?12:20;link[0x40]=1;link[0x47]=mode==0;link[0x48]=mode!=3;
  const auto before=link;bool fixedPolicy=mode<=1;
  assert(wrappedFeature(link.data(),13)==(mode==0?1:0)); // ordinary display/brightness caller
  for(auto cp:{0,0x130,0x140,0x220,0x221}){
   std::array<uint8_t,0x200> proxy{};put(proxy.data(),0x48,reinterpret_cast<uintptr_t>(link.data()));update(proxy.data(),cp);
   uint64_t expected=fixedPolicy?4:cp==0?0:cp==0x221||mode!=3?4:2;
   assert(get<uint64_t>(proxy.data(),0xc8)==expected);
   assert(get<uint16_t>(proxy.data(),0xc4)==(fixedPolicy?0x221:cp==0?0:mode==3?cp:0x221));
  }
  std::array<uint8_t,0x200> proxy{};put(proxy.data(),0x48,reinterpret_cast<uintptr_t>(link.data()));put<uintptr_t>(proxy.data(),0x68,1);
  eventAdds=0;assert(init(proxy.data(),loop.data())==0);assert(eventAdds==2);
  assert(get<uint64_t>(proxy.data(),0xc8)==(fixedPolicy?4:0));
  put(proxy.data(),0x40,reinterpret_cast<uintptr_t>(controller.data()));std::array<uint8_t,0x100> path{};
  authRequests=stateCalls=0;assert(program(proxy.data(),path.data(),true)==0);
  assert(authRequests==(fixedPolicy?0:1));assert(stateCalls==(fixedPolicy?1:0));if(fixedPolicy)assert(stateValue);
  if(fixedPolicy){assert(program(proxy.data(),path.data(),false)==0);assert(stateCalls==2&&!stateValue);}
  for(bool on:{true,false}) {
   std::array<uint8_t,0x400> l1{};put(l1.data(),0x318,reinterpret_cast<uintptr_t>(link.data()));put(l1.data(),0x320,reinterpret_cast<uintptr_t>(mockProxy.data()));
   capabilityReads=0;assert(lib1(l1.data(),on)==0);
   assert(capabilityReads==(!fixedPolicy && on?1:0));
   assert(get<uint32_t>(l1.data(),0x10)==(fixedPolicy?8:on?3:7));
   if(fixedPolicy)assert(get<uint32_t>(l1.data(),0x14)==(on?5:6));
   std::array<uint8_t,0x100> l2{};put(l2.data(),0xa8,reinterpret_cast<uintptr_t>(link.data()));put(l2.data(),0x98,reinterpret_cast<uintptr_t>(mockProxy.data()));
   assert(lib2(l2.data(),on)==0);
   assert(get<uint32_t>(l2.data(),0x14)==(fixedPolicy?8:on?0:2));
   assert(get<uint32_t>(l2.data(),0x2c)==(fixedPolicy?4:2));
   if(fixedPolicy)assert(get<uint32_t>(l2.data(),0x18)==(on?5:6));
  }
  assert(link==before);assert(wrappedFeature(link.data(),13)==(mode==0?1:0));
 }
 assert(hits[0]==1 && hits[1]==5 && hits[2]==2 && hits[3]==2 && hits[4]==2);
 // Concurrent readers cannot leak a Fixed state to ordinary callers.
 enabled=true;std::vector<std::thread> workers;
 for(unsigned i=0;i<8;++i)workers.emplace_back([&]{
  std::array<uint8_t,0x100> link{};put(link.data(),0,expectedVtable);link[0x1c]=20;link[0x40]=1;link[0x48]=1;auto before=link;
  for(unsigned j=0;j<2000;++j){std::array<uint8_t,0x200> proxy{};put(proxy.data(),0x48,reinterpret_cast<uintptr_t>(link.data()));update(proxy.data(),0);assert(get<uint64_t>(proxy.data(),0xc8)==4);assert(wrappedFeature(link.data(),13)==0);}
  assert(link==before);
 });for(auto &t:workers)t.join();
 munmap(arena,0x50000);
 printf("Exact native init/update/program/HDCP1/HDCP2 calls, unchanged external routing, unchanged link bytes, 16000 concurrent updates, %zu one-byte fingerprint rejections: PASS\n",corrupted);
}
int main(int argc,char**argv){unit();if(argc==2)native(argv[1]);else puts("Native fixtures not supplied; hardware/runtime acceptance remains pending.");}
