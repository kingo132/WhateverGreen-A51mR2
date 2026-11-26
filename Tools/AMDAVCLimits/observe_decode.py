import lldb
seen=set()
def on_decode(frame,bp,internal):
 s=frame.FindRegister('rdi').GetValueAsUnsigned()
 if s in seen:return False
 seen.add(s)
 opt=lldb.SBExpressionOptions();opt.SetIgnoreBreakpoints(True);opt.SetTimeoutInMicroSeconds(2000000);opt.SetLanguage(lldb.eLanguageTypeC)
 r=frame.EvaluateExpression(f'(int)avc_observe_session((void*){s})',opt)
 print('SESSION_OBSERVER',r.GetValue(),r.GetError())
 return False
def __lldb_init_module(d,internal):
 b=d.GetSelectedTarget().BreakpointCreateByName('VTDecompressionSessionDecodeFrame');b.SetScriptCallbackFunction('observe_decode.on_decode')
