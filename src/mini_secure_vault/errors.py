"""Project-specific exceptions for Mini Secure Vault."""


class VaultError(Exception):
    """Base class for vault errors."""


class VaultAlreadyInitializedError(VaultError):
    """Raised when initializing an existing vault."""


class VaultNotInitializedError(VaultError):
    """Raised when a vault file does not exist."""


class VaultAuthenticationError(VaultError):
    """Raised when a password is wrong or encrypted data was modified."""


class VaultFormatError(VaultError):
    """Raised when a vault file has an invalid structure."""


class EntryAlreadyExistsError(VaultError):
    """Raised when adding an entry that already exists."""


class EntryNotFoundError(VaultError):
    """Raised when an entry cannot be found."""
