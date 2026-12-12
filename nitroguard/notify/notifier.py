"""Desktop notifications with game mode, rate limiting and escalation.

Follows the GUARD-005 notification proposal:
- every alert is recorded (AlertStore) before any notification;
- INFO stays in history only; ATTENTION is rate-limited and grouped;
- HIGH waits while a full-screen game runs, then shows;
- CRITICAL / UNAVAILABLE always try to show, and repeat until marked seen;
- toasts carry the title and the action only, never full paths.

Toasts use Windows' own WinRT API through PowerShell, so there is no
third-party dependency. If a toast cannot be shown, the alert is still in
the history and on the console.
"""
import ctypes
import os
import time
from xml.sax.saxutils import escape
from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, LABEL, RANK, UNAVAILABLE
from nitroguard.windows.powershell import ps

# PowerShell's registered AppUserModelID: lets an unpackaged script show toasts.
APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
TOAST_PS = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($env:NITRO_TOAST_XML)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:NITRO_APP_ID).Show($toast)
'shown'
"""

# SHQueryUserNotificationState values (shellapi.h)
QUNS_NOT_PRESENT, QUNS_BUSY, QUNS_D3D_FULLSCREEN, QUNS_PRESENTATION, QUNS_ACCEPTS, QUNS_QUIET, QUNS_APP = 1, 2, 3, 4, 5, 6, 7
BUSY_STATES = {QUNS_NOT_PRESENT, QUNS_BUSY, QUNS_D3D_FULLSCREEN, QUNS_PRESENTATION}

ATTENTION_PER_HOUR = 5
ESCALATE_FIRST = 5 * 60
ESCALATE_EVERY = 30 * 60
HIGH_REPEAT = 15 * 60


def notification_state():
    """Return the SHQueryUserNotificationState value, or None if unknown."""
    if os.name != "nt":
        return None
    try:
        state = ctypes.c_int(0)
        hr = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
        return state.value if hr == 0 else None
    except (AttributeError, OSError):
        return None


def toast_xml(title, body, level):
    loud = level in {CRITICAL, UNAVAILABLE, HIGH}
    audio = '<audio src="ms-winsoundevent:Notification.Default"/>' if loud else '<audio silent="true"/>'
    duration = ' duration="long"' if loud else ""
    return (f'<toast{duration}><visual><binding template="ToastGeneric">'
            f'<text>{escape("Nitro GameGuard · " + LABEL[level])}</text>'
            f'<text>{escape(title[:120])}</text><text>{escape(body[:240])}</text>'
            f'</binding></visual>{audio}</toast>')


def send_toast(title, body, level, ps_fn=ps):
    if os.name != "nt":
        return False
    r = ps_fn(TOAST_PS, {"NITRO_TOAST_XML": toast_xml(title, body, level), "NITRO_APP_ID": APP_ID}, timeout=20)
    return r.get("status") == "ok"


class Notifier:
    def __init__(self, store=None, sender=send_toast, state_fn=notification_state, clock=time.time,
                 attention_per_hour=ATTENTION_PER_HOUR):
        self.store = store
        self.sender = sender
        self.state_fn = state_fn
        self.clock = clock
        self.attention_per_hour = attention_per_hour
        self.sent_attention = []   # timestamps
        self.deferred = []         # (alert_id, alert) waiting for the game to end
        self.last_sent = {}        # alert_id -> (time, count)
        self.was_busy = False

    def busy(self):
        return self.state_fn() in BUSY_STATES

    def quiet(self):
        return self.state_fn() == QUNS_QUIET

    def _show(self, alert_id, alert, critical=False):
        body = alert.action if not alert.subject else f"{alert.subject}: {alert.action}"
        ok = self.sender(alert.title, body, alert.level)
        prev = self.last_sent.get(alert_id, (0, 0))
        self.last_sent[alert_id] = (self.clock(), prev[1] + 1)
        return ok

    def notify(self, alert_id, alert, is_new=True):
        """Decide what to do with one freshly recorded alert. Returns the action taken."""
        if not is_new:
            return "merged"
        level = alert.level
        if level == INFO:
            return "history_only"
        if level in {CRITICAL, UNAVAILABLE}:
            self._show(alert_id, alert, critical=True)
            if self.busy():  # Windows may suppress toasts in full screen; show again afterwards
                self.deferred.append((alert_id, alert))
                return "shown_and_deferred"
            return "shown"
        if self.busy() or self.quiet():
            self.deferred.append((alert_id, alert))
            return "deferred"
        if level == ATTENTION:
            now = self.clock()
            self.sent_attention = [t for t in self.sent_attention if now - t < 3600]
            if len(self.sent_attention) >= self.attention_per_hour:
                self.deferred.append((alert_id, alert))
                return "rate_limited"
            self.sent_attention.append(now)
        self._show(alert_id, alert)
        return "shown"

    def tick(self):
        """Call periodically: flush deferred alerts after a game, repeat unseen criticals."""
        actions = []
        busy = self.busy()
        if not busy and self.deferred:
            serious = [(i, a) for i, a in self.deferred if RANK[a.level] >= RANK[HIGH]]
            minor = [(i, a) for i, a in self.deferred if RANK[a.level] < RANK[HIGH]]
            for i, a in serious:
                self._show(i, a)
                actions.append(("shown_after_busy", i))
            if minor:
                self.sender(f"{len(minor)} aviso(s) enquanto você jogava",
                            "Abra o Nitro GameGuard para ver os detalhes.", ATTENTION)
                actions.append(("summary", len(minor)))
            self.deferred = []
        if self.store is not None:
            now = self.clock()
            for alert_id, payload, _ in self.store.pending(minimum=HIGH):
                sent_at, count = self.last_sent.get(alert_id, (None, 0))
                if sent_at is None:
                    continue  # never shown by this notifier instance (e.g. older session)
                level = payload["level"]
                if busy and level not in {CRITICAL, UNAVAILABLE}:
                    continue
                if level in {CRITICAL, UNAVAILABLE}:
                    wait = ESCALATE_FIRST if count <= 1 else ESCALATE_EVERY
                elif count <= 1:
                    wait = HIGH_REPEAT
                else:
                    continue  # HIGH repeats only once
                if now - sent_at >= wait:
                    ok = self.sender("Lembrete: " + payload["title"], payload["action"], level)
                    self.last_sent[alert_id] = (now, count + 1)
                    actions.append(("repeated", alert_id))
        self.was_busy = busy
        return actions
