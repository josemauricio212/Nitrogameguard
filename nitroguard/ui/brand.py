"""NitroGameGuard brand tokens; standard-library Tk support."""
GREEN = "#176B4D"
MINT = "#E3F2E9"
WHITE = "#FFFFFF"
BG = "#F3F5F4"
BORDER = "#DCE3DF"
INK = "#20352C"
MUTED = "#52665D"
HOVER = "#12563E"
DANGER = "#A32638"
AMBER = "#8A5200"
WARNING_BG = "#FFF1DA"
DANGER_BG = "#FCE8EB"
FONT = "Lato"
FALLBACK = "Segoe UI"
SHIELD = ((32,4),(56,13),(56,32),(52,44),(43,54),(32,60),(21,54),(12,44),(8,32),(8,13))
MONOGRAM = ((22,41),(22,22),(42,41),(42,22))
LEVEL_COLOR = {"critical": DANGER, "unavailable": DANGER, "high": AMBER, "attention": AMBER, "info": MUTED}

def draw_logo(canvas, size=44, background=BG):
    canvas.configure(width=size,height=size,bg=background,highlightthickness=0)
    def points(coords):
        return [v*size/64 for point in coords for v in point]
    canvas.create_polygon(*points(SHIELD),fill=GREEN,outline="")
    canvas.create_line(*points(MONOGRAM),fill=WHITE,width=max(2,size*4/64),capstyle="round",joinstyle="round")

def alert_status(level, verified):
    if level in {"critical","unavailable"}:
        return "Ação necessária", DANGER, DANGER_BG
    if level in {"high","attention"}:
        return "Revisar alertas", AMBER, WARNING_BG
    if not verified:
        return "Estado não verificado", MUTED, BG
    return "Sem alertas prioritários", GREEN, MINT
