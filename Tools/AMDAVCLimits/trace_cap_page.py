# Apply the production two-byte capability change ONLY to the debugger-owned probe.
import lldb,json,os,hashlib
UUID='1181E2CA-31B3-3DF0-90E2-3AE70552D753'
PAGE_HASH='9272a102f81da108eefe387b453db55ae6e7276816c8a83f7e975a59af4f6551'
HEADER_HASH='31c19a8353b7b504498e8b6afbe24a9c298534a05aa8370111cab77f677b7c23'
ORIGINAL=bytes.fromhex('0000900000001c02400000004000000000100000000900004000000040000000')
PATCHED=bytes.fromhex('0000960000001c02400000004000000000100000000a00004000000040000000')
def record(x):
 with open(os.getenv('AVC_TRACE', 'page-trace.jsonl'),'a') as f:f.write(json.dumps(x)+'\n')
def on_entry(frame,bp,internal):
 p=frame.GetThread().GetProcess();t=p.GetTarget();m=t.FindModule(lldb.SBFileSpec('AMDRadeonVADriver2'));e=lldb.SBError()
 if m.GetUUIDString()!=UUID:record({'rejected':'uuid'});return False
 base=m.GetObjectFileHeaderAddress().GetLoadAddress(t)
 header=p.ReadMemory(base,4096,e);page=p.ReadMemory(base+0x87000,4096,e)
 if hashlib.sha256(header).hexdigest()!=HEADER_HASH or hashlib.sha256(page).hexdigest()!=PAGE_HASH:
  record({'rejected':'fingerprint','header':hashlib.sha256(header).hexdigest(),'page':hashlib.sha256(page).hexdigest()});return False
 assert page[0x760:0x780]==ORIGINAL
 n=p.WriteMemory(base+0x87760,PATCHED,e)
 record({'event':'private-capability-page','uuid':UUID,'changed_bytes':sum(a!=b for a,b in zip(ORIGINAL,PATCHED)),'written':n,'error':str(e),'height':2560,'area':9830400})
 assert n==32 and e.Success()
 p.GetTarget().BreakpointDelete(bp.GetBreakpoint().GetID())
 return False
def __lldb_init_module(d,internal):
 b=d.GetSelectedTarget().BreakpointCreateByName('_ZN17VAAcceleratorInfo14getExtraIdInfoEjjP11_VAHWConfig');b.SetScriptCallbackFunction('trace_cap_page.on_entry')
