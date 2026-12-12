"""Incident workflow; no automatic external account or Windows state changes."""
from nitroguard.adaptive.profiles import profile

def assess(gate, app, evidence, *, operator_confirmed=False):
    p=profile(app)
    if evidence not in {"process_access_review","provider_detection","operator_incident"}:
        raise ValueError("Unknown evidence")
    if type(operator_confirmed) is not bool:
        raise ValueError("Invalid confirmation")
    # A name-based observation is not a confirmed compromise. Explicit operator
    # confirmation is required even for a provider detection before suspension.
    if operator_confirmed:
        gate.suspend(app)
    return {"app":app,"evidence":evidence,"local_authorizations":gate.status(app),
            "review_required":True,"external_containment_applied":False,
            "external_sessions_revoked":False,
            "steps":["If compromise is suspected, disconnect the affected device.",
                     "Use a trusted device for provider-supported session revocation and recovery.",
                     p["guidance"],
                     "Review containment before issuing new local authorizations."]}
