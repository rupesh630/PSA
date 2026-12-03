"""Database models for salted password history and reuse prevention."""

from django.contrib.auth.hashers import check_password, make_password
from django.db import models


class PasswordHistory(models.Model):
    """Stores salted, stretched password hashes to prevent password reuse.

    Security design:
        - Plaintext passwords are NEVER saved to the database.
        - `make_password()` generates a unique random salt per entry and runs
          Django's default key-stretching algorithm (PBKDF2-HMAC-SHA256).
        - Because each entry has its own random salt, reuse checks cannot use
          SQL equality (`WHERE password_hash = ...`); instead, `check_password()`
          extracts the stored salt and verifies the candidate password in
          constant time.
    """

    password_hash = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Password History Entry"
        verbose_name_plural = "Password History Entries"

    @property
    def algorithm(self) -> str:
        """Return the hash algorithm prefix (e.g., 'pbkdf2_sha256') for inspection."""
        return self.password_hash.split("$", 1)[0] if "$" in self.password_hash else "unknown"

    @classmethod
    def is_reused(cls, raw_password: str) -> bool:
        """Return True if `raw_password` matches any stored password hash."""
        if not raw_password:
            return False
        # Check newest entries first and stream hashes to avoid loading all rows at once.
        for stored_hash in cls.objects.order_by("-created_at").values_list("password_hash", flat=True).iterator(chunk_size=100):
            if check_password(raw_password, stored_hash):
                return True
        return False

    @classmethod
    def record_password(cls, raw_password: str) -> "PasswordHistory":
        """Hash `raw_password` with a fresh salt and persist only the hash."""
        return cls.objects.create(password_hash=make_password(raw_password))

    def __str__(self) -> str:
        return f"PasswordHistory(id={self.pk}, alg={self.algorithm}, created_at={self.created_at:%Y-%m-%d %H:%M})"
