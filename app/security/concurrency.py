"""Plafond des opérations sortantes simultanées, sans file d'attente."""


class ScanGate:
    """Compte les analyses en cours, au total et par client.

    Le refus est immédiat : une requête qui dépasse le plafond n'attend pas, elle
    reçoit un 503. La boucle asyncio n'est jamais suspendue entre le contrôle et
    l'incrément, donc aucun verrou n'est nécessaire. Le plafond vaut par processus :
    avec N workers, le total réel est N fois cette valeur.
    """

    def __init__(self, total: int, per_client: int) -> None:
        self._total = total
        self._per_client = per_client
        self._active = 0
        self._clients: dict[str, int] = {}

    @property
    def active(self) -> int:
        return self._active

    def try_acquire(self, client: str) -> bool:
        if self._active >= self._total:
            return False
        if self._clients.get(client, 0) >= self._per_client:
            return False
        self._active += 1
        self._clients[client] = self._clients.get(client, 0) + 1
        return True

    def release(self, client: str) -> None:
        self._active = max(0, self._active - 1)
        remaining = self._clients.get(client, 0) - 1
        if remaining > 0:
            self._clients[client] = remaining
        else:
            self._clients.pop(client, None)
