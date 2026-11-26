#!/usr/bin/env python3
"""Read the exact local KC into private test fixtures. Does not change the OS.
Apple code bytes must not be committed or redistributed with this repository.
"""
import argparse, hashlib, json, mmap, pathlib, struct, uuid
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--output',type=pathlib.Path,required=True)
p.add_argument('--kc',type=pathlib.Path,default=pathlib.Path('/System/Library/KernelCollections/SystemKernelExtensions.kc'))
a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
with a.kc.open('rb') as f:
 d=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 cursor=32; offset=None
 for _ in range(struct.unpack_from('<I',d,16)[0]):
  command,size=struct.unpack_from('<II',d,cursor)
  if command==0x80000035:
   vm,off,string=struct.unpack_from('<QQI',d,cursor+8)
   if d[cursor+string:cursor+size].split(b'\0')[0]==b'com.apple.kext.AMDRadeonX6000Framebuffer':offset=off;imagevm=vm
  cursor+=size
 assert offset is not None
 cursor=offset+32;segments=[];ident=None
 for _ in range(struct.unpack_from('<I',d,offset+16)[0]):
  command,size=struct.unpack_from('<II',d,cursor)
  if command==0x1b:ident=str(uuid.UUID(bytes=d[cursor+8:cursor+24]))
  if command==0x19:
   v=struct.unpack_from('<II16sQQQQIIII',d,cursor);segments.append((v[3],v[5],v[6]))
  if command==2:symoff,count,stroff,strsize=struct.unpack_from('<IIII',d,cursor+8)
  cursor+=size
 assert ident=='f527f501-cd46-34d0-aeb3-c8e5c8adf2c8',ident
 symbols=[]
 for i in range(count):
  string,kind,section,desc,value=struct.unpack_from('<IBBHQ',d,symoff+16*i)
  if string and value:
   name=d[stroff+string:stroff+string+400].split(b'\0')[0].decode();symbols.append((value,name))
 symbols.sort()
 selected={'__ZN27AMDRadeonX6000_AmdHdcpProxy14initializeHdcpEP10IOWorkLoop':'Initialize',
 '__ZN27AMDRadeonX6000_AmdHdcpProxy13updateCPLevelEt':'Update',
 '__ZN27AMDRadeonX6000_AmdHdcpProxy11programHdcpEP16AmdFbDisplayPathb':'Program',
 '__ZN26AMDRadeonX6000_AmdHdcp1Lib10initializeEb':'Lib1',
 '__ZN26AMDRadeonX6000_AmdHdcp2Lib13prepareHeaderEb':'Lib2',
 '__ZNK22AMDRadeonX6000_AmdLink10getFeatureE14AmdLinkFeature':'Feature'}
 result={'uuid':ident,'functions':{}}
 for i,(value,name) in enumerate(symbols):
  if name not in selected:continue
  end=symbols[i+1][0];seg=next(s for s in segments if s[0]<=value and end<=s[0]+s[2]);start=seg[1]+value-seg[0]
  code=d[start:start+end-value];label=selected[name];(a.output/(label+'.bin')).write_bytes(code)
  result['functions'][label]={'symbol':name,'offset':hex(value-imagevm),'size':len(code),'sha256':hashlib.sha256(code).hexdigest()}
 result['boundaries']={n:hex(v-imagevm)for v,n in symbols if 'AmdHdcpProxy14getHDCPVersion' in n or 'AmdHdcpProxy8setState' in n}
 assert len(result['functions'])==6
 (a.output/'manifest.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
