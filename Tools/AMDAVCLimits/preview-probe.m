// SPDX-License-Identifier: BSD-3-Clause
#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
int main(int argc,const char **argv) {@autoreleasepool {
 if(argc!=2)return 2;
 AVURLAsset *asset=[AVURLAsset URLAssetWithURL:[NSURL fileURLWithPath:@(argv[1])] options:nil];
 double duration=CMTimeGetSeconds(asset.duration);if(!isfinite(duration) || duration<3)return 3;
 AVAssetImageGenerator *g=[[AVAssetImageGenerator alloc] initWithAsset:asset];
 g.appliesPreferredTrackTransform=YES;g.maximumSize=CGSizeMake(1280,1280);
 double points[]={1,duration/2,duration-2};
 for(int i=0;i<3;i++) {
  NSError *error=nil;CMTime actual;CGImageRef image=[g copyCGImageAtTime:CMTimeMakeWithSeconds(points[i],600) actualTime:&actual error:&error];
  if(!image){fprintf(stderr,"preview error=%s\n",error.description.UTF8String);return 4;}
  printf("PREVIEW requested=%.3f actual=%.3f width=%zu height=%zu\n",points[i],CMTimeGetSeconds(actual),CGImageGetWidth(image),CGImageGetHeight(image));
  CGImageRelease(image);
 }
 return 0;
}}
