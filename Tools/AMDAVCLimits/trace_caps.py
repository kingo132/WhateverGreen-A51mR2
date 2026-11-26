import lldb,json,os
out=os.getenv('VT_CAP_TRACE', 'trace-caps-events.jsonl')
EXPECTED_UUID='1181E2CA-31B3-3DF0-90E2-3AE70552D753'
def record(x):
 with open(out,'a') as f:f.write(json.dumps(x)+'\n')
def cap_enter(frame,bp,internal):
 p=frame.GetThread().GetProcess();e=lldb.SBError();sp=frame.FindRegister('rsp').GetValueAsUnsigned();addr=p.ReadUnsignedFromMemory(sp,8,e)
 buf=frame.FindRegister('rdx').GetValueAsUnsigned();hw=frame.FindRegister('rdi').GetValueAsUnsigned();sub=frame.FindRegister('rsi').GetValueAsUnsigned()
 record(dict(event='getExtra-enter',hw=hw,sub=sub,buffer=buf))
 b=p.GetTarget().BreakpointCreateByAddress(addr);b.SetOneShot(True);b.SetScriptCallbackFunction('trace_caps.cap_return');internal['unused']=0
 pending[addr]=buf
 return False
pending={}
def cap_return(frame,bp,internal):
 p=frame.GetThread().GetProcess();e=lldb.SBError();buf=pending.pop(frame.GetPC());data=p.ReadMemory(buf,160,e)
 record(dict(event='getExtra-return',retval=frame.FindRegister('rax').GetValueAsUnsigned(),data=data.hex(),words=[int.from_bytes(data[i:i+4],'little') for i in range(0,len(data),4)]))
 module=p.GetTarget().FindModule(lldb.SBFileSpec('AMDRadeonVADriver2'))
 if module.GetUUIDString()==EXPECTED_UUID and os.getenv('VT_CAP_EXPERIMENT') in ('height','height-area') and int.from_bytes(data[8:12],'little')==5 and int.from_bytes(data[0x34:0x38],'little')==2304:
  n=p.WriteMemory(buf+0x34,(4096).to_bytes(4,'little'),e)
  record(dict(event='local-height-experiment',bytes=n,error=str(e)))
  if os.getenv('VT_CAP_EXPERIMENT')=='height-area' and int.from_bytes(data[0x20:0x24],'little')==9437184:
   n=p.WriteMemory(buf+0x20,(4096*4096).to_bytes(4,'little'),e)
   record(dict(event='local-area-experiment',bytes=n,error=str(e)))
 return False
def __lldb_init_module(d,internal):
 b=d.GetSelectedTarget().BreakpointCreateByName('_ZN17VAAcceleratorInfo14getExtraIdInfoEjjP11_VAHWConfig');b.SetScriptCallbackFunction('trace_caps.cap_enter')
