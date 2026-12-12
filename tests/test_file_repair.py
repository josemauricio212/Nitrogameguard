import hashlib
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from nitroguard.repair.archive_inspector import inspect_zip
from nitroguard.repair.trusted_replacement import verify_candidate
from nitroguard.repair.planner import plan

class FileRepairTests(unittest.TestCase):
    def test_archive_metadata_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.zip"
            with ZipFile(p,"w") as z:
                z.writestr("manual.txt","harmless fixture")
            before=p.read_bytes()
            r=inspect_zip(p)
            self.assertEqual(r["status"],"metadata_observed")
            self.assertFalse(r["extracted"])
            self.assertEqual(p.read_bytes(),before)
            self.assertEqual(list(Path(d).iterdir()),[p])

    def test_archive_flags(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.zip"
            with ZipFile(p,"w") as z:
                z.writestr("setup.exe","inert fixture, not executable")
                z.writestr("../outside.txt","inert fixture")
                z.writestr("nested.zip","inert fixture")
            r=inspect_zip(p)
            self.assertEqual(r["status"],"review_required")
            self.assertTrue({"unsafe_member_path","active_content_present","nested_archive_present"}.issubset(r["flags"]))
            self.assertFalse(r["modified"])

    def test_malformed_archive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.zip"
            p.write_bytes(b"not a zip")
            self.assertEqual(inspect_zip(p)["status"],"inconclusive")

    def test_candidate_reference(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.txt"
            p.write_bytes(b"publisher fixture")
            digest=hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(verify_candidate(p,digest)["status"],"reference_hash_matches")
            p.write_bytes(b"different fixture")
            r=verify_candidate(p,digest)
            self.assertEqual(r["status"],"reference_hash_mismatch")
            self.assertFalse(r["execution_authorized"])

    def test_invalid_reference(self):
        with self.assertRaises(ValueError):
            verify_candidate("fixture.txt","unknown")

    def test_executable_repair_is_delegated(self):
        r=plan("game.dll","threat_detected","steam")
        self.assertEqual(r["strategy"],"official_replacement_or_defender_remediation")
        self.assertFalse(r["modified"])
        self.assertFalse(r["execution_authorized"])
        self.assertTrue(any("Steam" in s for s in r["steps"]))

    def test_no_detection_does_not_authorize(self):
        r=plan("game.exe","no_detection_unconfirmed","epic")
        self.assertFalse(r["execution_authorized"])

    def test_safe_label_rejected(self):
        with self.assertRaises(ValueError):
            plan("game.exe","safe")
