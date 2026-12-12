"""Fixed profiles. Executable names are routing hints, NOT verified identities."""
PROFILES = {
    "chrome": (("chrome.exe",), "Review Chrome updates, extensions and native session protection."),
    "edge": (("msedge.exe",), "Review Edge updates, extensions and native session protection."),
    "firefox": (("firefox.exe",), "Review Firefox updates and trusted extensions."),
    "brave": (("brave.exe",), "Review Brave updates and trusted extensions."),
    "vscode": (("code.exe","code - insiders.exe"), "Use Workspace Trust, trusted extensions and isolated test projects."),
    "steam": (("steam.exe","steamwebhelper.exe"), "Review Steam Guard and authorized devices from a trusted device."),
    "epic": (("epicgameslauncher.exe","epicwebhelper.exe"), "Review MFA and sessions using official account settings."),
    "discord": (("discord.exe","discordptb.exe","discordcanary.exe"), "Review authorized applications and sessions from a trusted device."),
    "github": ((), "Review passkeys, authorized applications and scoped credentials in official GitHub settings."),
    "gameguard": ((), "Use a reviewed source release and least privilege."),
}

def profile(app):
    if app not in PROFILES:
        raise ValueError("Unknown application profile")
    names, guidance = PROFILES[app]
    return {"app":app,"process_names":list(names),"guidance":guidance,
            "identity_verified":False,"isolation_enforced":False,
            "external_session_revoked":False}
