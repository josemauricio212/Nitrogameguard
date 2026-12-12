import json
import unittest
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree as ET
from nitroguard.adaptive.profiles import profile, PROFILES
from nitroguard.adaptive.leases import LeaseGate
from nitroguard.adaptive.risk import assess
from nitroguard.windows.barriers import barrier_status, LSASS_ASR
from nitroguard.shields.accounts import account_signal
from nitroguard.response import identity_review

def ok(value):
    return {"status":"ok","output":json.dumps(value)}

class AdaptiveTests(unittest.TestCase):
    def test_profile_separation(self):
        self.assertEqual(len(PROFILES),10)
        self.assertFalse(profile("chrome")["identity_verified"])
        self.assertFalse(profile("vscode")["isolation_enforced"])
        with self.assertRaises(ValueError):
            profile("unknown")
    def test_lease_is_app_bound(self):
        g=LeaseGate()
        a=g.issue("chrome")
        self.assertTrue(g.verify("chrome",a))
        self.assertFalse(g.verify("steam",a))
    def test_expiry(self):
        clock=[100.0]
        g=LeaseGate(clock=lambda:clock[0])
        a=g.issue("chrome",ttl=1)
        clock[0]+=1
        self.assertFalse(g.verify("chrome",a))
    def test_tamper(self):
        g=LeaseGate()
        a=g.issue("chrome")
        self.assertFalse(g.verify("chrome",replace(a,expires=a.expires+5000)))
    def test_revoke_individually(self):
        g=LeaseGate()
        a,b=g.issue("chrome"),g.issue("steam")
        g.suspend("chrome")
        self.assertFalse(g.verify("chrome",a))
        self.assertTrue(g.verify("steam",b))
        with self.assertRaises(PermissionError):
            g.issue("chrome")
    def test_resume_requires_review(self):
        g=LeaseGate()
        old=g.issue("chrome")
        g.suspend("chrome")
        with self.assertRaises(PermissionError):
            g.resume("chrome")
        g.resume("chrome",containment_reviewed=True)
        self.assertFalse(g.verify("chrome",old))
        self.assertTrue(g.verify("chrome",g.issue("chrome")))
    def test_heuristic_does_not_revoke(self):
        g=LeaseGate()
        a=g.issue("vscode")
        r=assess(g,"vscode","process_access_review")
        self.assertTrue(g.verify("vscode",a))
        self.assertTrue(r["review_required"])
    def test_confirmed_incident(self):
        g=LeaseGate()
        a=g.issue("discord")
        r=assess(g,"discord","operator_incident",operator_confirmed=True)
        self.assertFalse(g.verify("discord",a))
        self.assertFalse(r["external_sessions_revoked"])
        self.assertFalse(r["external_containment_applied"])
    def test_posture_unknown(self):
        r=barrier_status(lambda *a,**k:{"status":"unavailable"})
        self.assertEqual(r["tpm"],"unknown")
        self.assertEqual(r["lsass_asr"],"unknown")
    def test_posture_configuration_not_enforcement(self):
        values=iter([ok({"Present":True,"Ready":True}),ok({"Ids":[LSASS_ASR],"Actions":[1]})])
        r=barrier_status(lambda *a,**k:next(values))
        self.assertEqual(r["tpm"],"reported_ready")
        self.assertEqual(r["lsass_asr"],"block_configured")
        self.assertFalse(r["enforcement_verified"])
        self.assertFalse(r["tpm_keys_created"])
    def test_duplicate_asr_is_unknown(self):
        values=iter([ok({}),ok({"Ids":[LSASS_ASR,LSASS_ASR],"Actions":[1,0]})])
        self.assertEqual(barrier_status(lambda *a,**k:next(values))["lsass_asr"],"unknown")
    def test_developer_messenger_signals(self):
        for name,expected in (("Code.exe","developer_process_access_review"),("Discord.exe","messenger_process_access_review")):
            e={"id":10,"record":1,"data":{"SourceImage":r"C:\Lab\fixture.exe","TargetImage":"C:\\Apps\\"+name,"GrantedAccess":"0x0010"}}
            self.assertEqual(account_signal(e),expected)
            r=identity_review(lambda **k:{"status":"ok","events":[e],"possibly_truncated":False},lambda:{})
            self.assertIn(expected,r["account_signals"])
            self.assertFalse(r["account_theft_prevented"])
    def test_offline_sandbox_configuration(self):
        p=Path(__file__).resolve().parents[1]/"docs"/"adaptive"/"offline-lab.wsb"
        root=ET.parse(p).getroot()
        self.assertEqual(root.tag,"Configuration")
        self.assertEqual(root.findtext("Networking"),"Disable")
        self.assertEqual(root.findtext("ClipboardRedirection"),"Disable")
        self.assertEqual(root.findtext("ProtectedClient"),"Enable")
        self.assertIsNone(root.find("MappedFolders"))
        self.assertIsNone(root.find("LogonCommand"))
