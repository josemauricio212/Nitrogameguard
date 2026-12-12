"""Mantém core.alerts.Alert alinhado a contracts/alert.schema.json."""
import dataclasses
import json
import unittest
from pathlib import Path

from nitroguard.core.alerts import LABEL, Alert

SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "contracts" / "alert.schema.json").read_text(encoding="utf-8"))


class AlertContractTests(unittest.TestCase):
    def test_fields_match_schema(self):
        fields = {f.name for f in dataclasses.fields(Alert)}
        self.assertEqual(fields, set(SCHEMA["properties"]))
        required = {f.name for f in dataclasses.fields(Alert)
                    if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING}
        self.assertEqual(required, set(SCHEMA["required"]))

    def test_levels_match_schema(self):
        self.assertEqual(set(LABEL), set(SCHEMA["properties"]["level"]["enum"]))


class LayerBoundaryTests(unittest.TestCase):
    def test_only_windows_layer_runs_powershell(self):
        root = Path(__file__).resolve().parent.parent / "nitroguard"
        offenders = [str(p.relative_to(root)) for p in root.rglob("*.py")
                     if "windows" not in p.parts and "subprocess" in p.read_text(encoding="utf-8")]
        self.assertEqual(offenders, [], "subprocess fora de nitroguard/windows/")


if __name__ == "__main__":
    unittest.main()
