"""Read-only TPM/ASR posture. Missing provider or policy is unknown, never 'protected'."""
import json
from nitroguard.windows.powershell import ps

LSASS_ASR="9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"
TPM_PS=r"""
$t=Get-Tpm -ErrorAction Stop
@{Present=$t.TpmPresent; Ready=$t.TpmReady} | ConvertTo-Json -Compress
"""
ASR_PS=r"""
$p=Get-MpPreference -ErrorAction Stop
@{Ids=@($p.AttackSurfaceReductionRules_Ids); Actions=@($p.AttackSurfaceReductionRules_Actions)} | ConvertTo-Json -Compress
"""
def query(script, fn):
    try:
        r=fn(script,timeout=30)
        if r.get("status")!="ok":
            return {}
        d=json.loads(r["output"])
        return d if isinstance(d,dict) else {}
    except (ValueError,KeyError,TypeError,AttributeError,OSError):
        return {}

def barrier_status(ps_fn=ps):
    t=query(TPM_PS,ps_fn)
    a=query(ASR_PS,ps_fn)
    state="unknown"
    if t.get("Present") is False:
        state="not_present"
    elif t.get("Present") is True:
        if t.get("Ready") is True:
            state="reported_ready"
        elif t.get("Ready") is False:
            state="not_ready"
    mode="unknown"
    ids,actions=a.get("Ids"),a.get("Actions")
    if (isinstance(ids,list) and isinstance(actions,list) and len(ids)==len(actions)
        and all(isinstance(i,str) for i in ids) and all(type(x) is int for x in actions)):
        hits=[x for i,x in zip(ids,actions) if i.lower()==LSASS_ASR]
        if len(hits)==1:
            mode={0:"disabled",1:"block_configured",2:"audit",6:"warn"}.get(hits[0],"unknown")
        elif not hits:
            mode="not_listed"
    return {"tpm":state,"lsass_asr":mode,"settings_changed":False,
            "tpm_keys_created":False,"enforcement_verified":False,
            "note":"Reported configuration only; verify effective policies on the actual device."}
