import unittest
from nitroguard.ui import brand as b

def luminance(color):
    v=[int(color[i:i+2],16)/255 for i in (1,3,5)]
    v=[x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in v]
    return sum(a*c for a,c in zip(v,(.2126,.7152,.0722)))

def contrast(a,c):
    l,h=sorted((luminance(a),luminance(c)))
    return (h+.05)/(l+.05)

class BrandTests(unittest.TestCase):
    def test_readable_colors(self):
        for a,c in [(b.WHITE,b.GREEN),(b.INK,b.WHITE),(b.MUTED,b.BG),(b.GREEN,b.MINT),
                    (b.AMBER,b.WARNING_BG),(b.DANGER,b.DANGER_BG)]:
            self.assertGreaterEqual(contrast(a,c),4.5,(a,c))
    def test_unknown_is_not_safe(self):
        self.assertEqual(b.alert_status("info",False)[0],"Estado não verificado")
    def test_critical_always_visible(self):
        for level in ("critical","unavailable"):
            self.assertEqual(b.alert_status(level,False)[1],b.DANGER)
            self.assertEqual(b.alert_status(level,True)[1],b.DANGER)
    def test_information_not_certification(self):
        self.assertEqual(b.alert_status("info",True)[0],"Sem alertas prioritários")
