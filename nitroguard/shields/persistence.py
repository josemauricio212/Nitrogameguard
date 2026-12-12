"""Compare successful, redacted persistence inventories; no registry writes."""
from nitroguard.core.alerts import Alert, ATTENTION, UNAVAILABLE

CATEGORIES = ("run", "tasks", "services", "startup")
MAX_ITEMS = 4096

def valid_inventory(items):
    return (isinstance(items, dict) and len(items) <= MAX_ITEMS
            and all(isinstance(k, str) and isinstance(v, str) and len(k) == 64
                    and len(v) == 64 for k, v in items.items()))

def compare(before, after):
    alerts = []
    for category in CATEGORIES:
        old, new = before.get(category), after.get(category)
        if not valid_inventory(old) or not valid_inventory(new):
            alerts.append(Alert(UNAVAILABLE, "persistence_" + category + "_unknown",
                "Cobertura de inicialização incompleta",
                "Inventário indisponível ou limitado: " + category,
                "Não é possível verificar alterações nesta categoria.",
                "Confira o Windows e as permissões; não desative proteções.", category))
            continue
        added = len(new.keys() - old.keys())
        changed = sum(old[k] != new[k] for k in old.keys() & new.keys())
        if added or changed:
            alerts.append(Alert(ATTENTION, "persistence_" + category,
                "Alterações na inicialização do Windows",
                f"{category}: {added} novos, {changed} alterados.",
                "Pode ser instalação legítima ou persistência indesejada.",
                "Revise a inicialização, tarefas e serviços antes de executar arquivos desconhecidos.", category))
    return alerts
