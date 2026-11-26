#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#import <VideoToolbox/VideoToolbox.h>
#include <stdatomic.h>
#include <unistd.h>
#include <dlfcn.h>
#import <Metal/Metal.h>
static _Atomic int frames=0, errors=0;
static const char *dumpPath=NULL;
static void output(void *ref, void *src, OSStatus status, VTDecodeInfoFlags flags, CVImageBufferRef image, CMTime pts, CMTime duration) {
    if(status) atomic_fetch_add(&errors,1);
    if(image && status==0) {
        if(atomic_fetch_add(&frames,1)==0 && dumpPath) {
            CVPixelBufferLockBaseAddress(image,kCVPixelBufferLock_ReadOnly);
            FILE *f=fopen(dumpPath,"wb");
            if(f) {for(size_t plane=0;plane<CVPixelBufferGetPlaneCount(image);plane++) {
                size_t width=CVPixelBufferGetWidthOfPlane(image,plane)*(plane==1?2:1), height=CVPixelBufferGetHeightOfPlane(image,plane), stride=CVPixelBufferGetBytesPerRowOfPlane(image,plane);
                const uint8_t *b=CVPixelBufferGetBaseAddressOfPlane(image,plane);
                for(size_t y=0;y<height;y++)fwrite(b+y*stride,1,width,f);
            } fclose(f);}
            CVPixelBufferUnlockBaseAddress(image,kCVPixelBufferLock_ReadOnly);
            printf("firstFramePTS=%lld/%d dump=%s\n",(long long)pts.value,pts.timescale,dumpPath);
        }
    }
}
// Zero-sample markers are not decodable video frames (including at EOF).
static CMSampleBufferRef nextVideoSample(AVAssetReaderTrackOutput *packets) {
    for(int i=0;i<1024;i++) {
        CMSampleBufferRef sample=[packets copyNextSampleBuffer];
        if(!sample)return NULL;
        CMFormatDescriptionRef format=CMSampleBufferGetFormatDescription(sample);
        if(CMSampleBufferGetNumSamples(sample)>0 && format && CMFormatDescriptionGetMediaType(format)==kCMMediaType_Video)return sample;
        CFRelease(sample);
    }
    return NULL;
}
int main(int argc,const char **argv) { @autoreleasepool {
    if(argc<2)return 2;
    dumpPath=getenv("VT_PROBE_DUMP");
    int frameLimit=30;
    if(getenv("VT_PROBE_FRAMES")) {int n=atoi(getenv("VT_PROBE_FRAMES"));if(n>0 && n<=600)frameLimit=n;else return 2;}
    BOOL require=YES;
    if(argc>2 && strcmp(argv[2],"software")==0)require=NO;
    for(id<MTLDevice> d in MTLCopyAllDevices()) printf("metalDevice=%s registryID=%llu\n",d.name.UTF8String,d.registryID);
    AVURLAsset *asset=[AVURLAsset URLAssetWithURL:[NSURL fileURLWithPath:@(argv[1])] options:nil];
    AVAssetTrack *track=[[asset tracksWithMediaType:AVMediaTypeVideo] firstObject];
    if(!track){fprintf(stderr,"No video track\n");return 3;}
    NSError *err=nil;
    AVAssetReader *reader=[[AVAssetReader alloc] initWithAsset:asset error:&err];
    AVAssetReaderTrackOutput *packets=[[AVAssetReaderTrackOutput alloc] initWithTrack:track outputSettings:nil];
    [reader addOutput:packets];
    if(![reader startReading]){fprintf(stderr,"Reader: %s\n",reader.error.description.UTF8String);return 4;}
    CMSampleBufferRef sample=nextVideoSample(packets);
    if(!sample){fprintf(stderr,"No compressed video samples: %s\n",reader.error.description.UTF8String);return 5;}
    CMVideoFormatDescriptionRef format=CMSampleBufferGetFormatDescription(sample);
    CMVideoDimensions dim=CMVideoFormatDescriptionGetDimensions(format);
    NSMutableDictionary *spec=[@{(__bridge NSString *)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder:@YES,
                         (__bridge NSString *)kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder:@(require)} mutableCopy];

    CFStringRef *sandboxKey=dlsym(RTLD_DEFAULT,"kVTVideoDecoderSpecification_EnableSandboxedVideoDecoder");
    if(getenv("VT_PROBE_INPROCESS") && sandboxKey) spec[(__bridge NSString*)*sandboxKey]=@NO;
    NSDictionary *attrs=@{(__bridge NSString *)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
                          (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey:@{}};
    VTDecompressionOutputCallbackRecord cb={output,NULL};VTDecompressionSessionRef session=NULL;
    OSStatus status=VTDecompressionSessionCreate(NULL,format,(__bridge CFDictionaryRef)spec,(__bridge CFDictionaryRef)attrs,&cb,&session);
    printf("width=%d height=%d requireHardware=%d createStatus=%d\n",dim.width,dim.height,require,status);fflush(stdout);
    if(status){CFRelease(sample);[reader cancelReading];return 6;}
    CFTypeRef hw=NULL;OSStatus prop=VTSessionCopyProperty(session,kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,NULL,&hw);
    printf("hardwarePropertyStatus=%d usingHardware=%d\n",prop,hw && CFGetTypeID(hw)==CFBooleanGetTypeID() && CFBooleanGetValue(hw));
    if(hw)CFRelease(hw);
    CFStringRef *usingSandbox=dlsym(RTLD_DEFAULT,"kVTDecompressionPropertyKey_UsingSandboxedVideoDecoder");
    CFTypeRef sb=NULL;if(usingSandbox){ OSStatus ss=VTSessionCopyProperty(session,*usingSandbox,NULL,&sb);printf("sandboxPropertyStatus=%d usingSandbox=%d\n",ss,sb && CFGetTypeID(sb)==CFBooleanGetTypeID() && CFBooleanGetValue(sb));if(sb)CFRelease(sb);}
    CFTypeRef gpu=NULL;OSStatus gp=VTSessionCopyProperty(session,kVTDecompressionPropertyKey_UsingGPURegistryID,NULL,&gpu);
    int64_t gid=0;if(gpu && CFGetTypeID(gpu)==CFNumberGetTypeID())CFNumberGetValue(gpu,kCFNumberSInt64Type,&gid);
    printf("gpuPropertyStatus=%d gpuRegistryID=%lld\n",gp,(long long)gid);if(gpu)CFRelease(gpu);
    int sent=0;
    do {
        status=VTDecompressionSessionDecodeFrame(session,sample,kVTDecodeFrame_EnableAsynchronousDecompression,NULL,NULL);
        CFRelease(sample);sample=NULL;sent++;
        if(status){printf("decodeStatus=%d\n",status);break;}
        if(sent%30==0)VTDecompressionSessionWaitForAsynchronousFrames(session);
        if(sent<frameLimit)sample=nextVideoSample(packets);
    } while(sample);
    OSStatus finish=VTDecompressionSessionFinishDelayedFrames(session);
    OSStatus wait=VTDecompressionSessionWaitForAsynchronousFrames(session);
    printf("submitted=%d outputFrames=%d callbackErrors=%d finish=%d wait=%d\n",sent,atomic_load(&frames),atomic_load(&errors),finish,wait);
    if(getenv("VT_PROBE_HOLD")) {printf("hold pid=%d\n",getpid());fflush(stdout);sleep(12);}
    BOOL readerFailed=reader.status==AVAssetReaderStatusFailed;
    if(readerFailed)fprintf(stderr,"Reader failed: %s\n",reader.error.description.UTF8String);
    VTDecompressionSessionInvalidate(session);CFRelease(session);[reader cancelReading];
    return readerFailed || status || finish || wait || atomic_load(&errors) || atomic_load(&frames)==0 ? 7 : 0;
}}
