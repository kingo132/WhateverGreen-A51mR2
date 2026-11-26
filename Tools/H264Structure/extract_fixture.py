from pathlib import Path
import ctypes,struct,hashlib,json,argparse
a=argparse.ArgumentParser();a.add_argument("--output",required=True);args=a.parse_args()
p=Path('/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.02');out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
lib=ctypes.CDLL('/usr/lib/libcompression.dylib');fn=lib.compression_decode_buffer;fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_int];fn.restype=ctypes.c_size_t
buf=ctypes.create_string_buffer(65536)
def raw(off,size):
 with open(str(p)+'/..namedfork/rsrc','rb') as f:
  f.seek(off//65536*4);a,b=struct.unpack('<II',f.read(8));f.seek(a);src=f.read(b-a)
 if src[0]==255:chunk=src[1:]
 else:
  n=fn(buf,65536,src,len(src),None,0x702);assert n==65536;chunk=buf.raw[:n]
 assert off%65536+size<=65536
 return chunk[off%65536:off%65536+size]
with p.open('rb') as f:
 f.seek(40);so,ss=struct.unpack('<QQ',f.read(16));f.seek(so);sig=f.read(ss)
_,_,count=struct.unpack_from('>III',sig);cd=None
for i in range(count):
 _,o=struct.unpack_from('>II',sig,12+i*8)
 if struct.unpack_from('>I',sig,o)[0]==0xfade0c02 and sig[o+37]==2:cd=sig[o:];break
assert cd is not None and cd[39]==12 and cd[36]==32
ho=struct.unpack_from('>I',cd,16)[0]
rows=[]
for name,off,size in [('header',0xc57c000,4096),('page',0xc57d000,4096),('block',0xc57c000,16384)]:
 data=raw(off,size)
 for k in range(0,size,4096):assert hashlib.sha256(data[k:k+4096]).digest()==cd[ho+(off+k)//4096*32:ho+(off+k)//4096*32+32]
 (out/(name+'.bin')).write_bytes(data);rows.append(dict(name=name,offset=off,size=size,sha256=hashlib.sha256(data).hexdigest()))
h=(out/'header.bin').read_bytes();o=32
for i in range(struct.unpack_from('<I',h,16)[0]):
 c,s=struct.unpack_from('<II',h,o)
 if c==0x1b: print('uuid',hex(o+8),h[o+8:o+24].hex())
 o+=s
print(json.dumps(rows,indent=2));(out/'manifest.json').write_text(json.dumps(rows,indent=2))
pg=(out/'page.bin').read_bytes();assert pg[0x4dc:0x4de]==bytes.fromhex('f6d3')
print('function',pg[0x4d4:0x51d].hex())
