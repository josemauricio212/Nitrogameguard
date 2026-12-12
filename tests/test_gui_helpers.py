import unittest
from unittest.mock import Mock,patch
try:
    from guard.gui import verdict_label, record_alerts, scan_report
except ImportError:
    verdict_label=None

@unittest.skipIf(verdict_label is None,"Tkinter not installed")
class GuiHelperTests(unittest.TestCase):
    def test_unknown_not_safe(self):
        self.assertEqual(verdict_label("unknown"),"Não verificado")
        self.assertIn("Inconclusivo",verdict_label("inconclusive"))
    def test_record_before_display(self):
        store=Mock()
        a=object()
        record_alerts([a],lambda:store)
        store.record.assert_called_once_with(a)
        store.close.assert_called_once()
    def test_scan_opt_in(self):
        with patch("guard.gui.record_alerts") as record:
            analyzer=Mock(return_value={"alerts":[],"verdict":"inconclusive"})
            scan_report("sample.txt",False,analyzer)
            self.assertFalse(analyzer.call_args.kwargs["use_defender"])
            record.assert_called_once()
