class AppError(Exception):
    """An error whose message is safe to show to the person."""

    def __init__(self, message: str, status: int = 400, code: str = "invalid"):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
