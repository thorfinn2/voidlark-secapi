"""Erreurs métier renvoyées au client sans détail interne."""


class AppError(Exception):
    """Erreur attendue, sérialisée en JSON stable."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int,
        details: dict | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}
