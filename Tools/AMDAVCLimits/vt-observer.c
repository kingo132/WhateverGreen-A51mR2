// SPDX-License-Identifier: BSD-3-Clause
#include <VideoToolbox/VideoToolbox.h>
#include <stdio.h>
static OSStatus observedCreate(CFAllocatorRef a,CMVideoFormatDescriptionRef f,CFDictionaryRef s,CFDictionaryRef p,const VTDecompressionOutputCallbackRecord *c,VTDecompressionSessionRef *o) {
    OSStatus r=VTDecompressionSessionCreate(a,f,s,p,c,o);
    if(r==0 && o && *o) {
        CFTypeRef hw=NULL;OSStatus ps=VTSessionCopyProperty(*o,kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,NULL,&hw);
        CMVideoDimensions d=CMVideoFormatDescriptionGetDimensions(f);
        fprintf(stderr,"AVC_TEST_VT_CREATE width=%d height=%d create=%d hardwareProperty=%d usingHardware=%d\n",d.width,d.height,r,ps,hw && CFGetTypeID(hw)==CFBooleanGetTypeID() && CFBooleanGetValue(hw));
        if(hw)CFRelease(hw);
    } else fprintf(stderr,"AVC_TEST_VT_CREATE create=%d\n",r);
    return r;
}
__attribute__((used)) static const struct {const void *replacement;const void *replacee;} interposers[] __attribute__((section("__DATA,__interpose"))) = {{(const void*)observedCreate,(const void*)VTDecompressionSessionCreate}};
__attribute__((visibility("default"))) int avc_observe_session(VTDecompressionSessionRef session) {
    CFTypeRef hw=NULL;OSStatus status=VTSessionCopyProperty(session,kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,NULL,&hw);
    fprintf(stderr,"AVC_TEST_SESSION hardwareProperty=%d usingHardware=%d\n",status,hw && CFGetTypeID(hw)==CFBooleanGetTypeID() && CFBooleanGetValue(hw));
    if(hw)CFRelease(hw);
    return status;
}
