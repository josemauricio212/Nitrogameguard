import argparse
import json
from nitroguard.adaptive.profiles import PROFILES, profile
from nitroguard.windows.barriers import barrier_status
from nitroguard.windows.identity import posture
from nitroguard.response import identity_review
from nitroguard.adaptive.leases import LeaseGate
from nitroguard.adaptive.risk import assess

def main():
    p=argparse.ArgumentParser(description="Nitro Adaptive Shield: posture and local simulation")
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("audit")
    pr=sub.add_parser("profile")
    pr.add_argument("app",choices=sorted(PROFILES))
    sim=sub.add_parser("simulate",help="In-memory synthetic incident only")
    sim.add_argument("app",choices=sorted(PROFILES))
    a=p.parse_args()
    if a.command=="audit":
        out={"barriers":barrier_status(),"native_identity":posture(),"telemetry":identity_review()}
    elif a.command=="profile":
        out=profile(a.app)
    else:
        gate=LeaseGate()
        lease=gate.issue(a.app)
        before=gate.verify(a.app,lease)
        incident=assess(gate,a.app,"operator_incident",operator_confirmed=True)
        out={"simulation":True,"valid_before":before,"valid_after":gate.verify(a.app,lease),
             "incident":incident,"no_external_changes":True}
    print(json.dumps(out,ensure_ascii=True,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
