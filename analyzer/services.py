"""Pure password strength evaluation and cryptographically secure suggestion logic.

This module is intentionally decoupled from Django models and HTTP views so
every scoring rule, pattern detector, and suggestion generator can be tested
directly in isolation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import re
import secrets
import string
from typing import Callable

MIN_LENGTH = 8
RECOMMENDED_LENGTH = 12
STRONG_LENGTH = 16

# Scoring thresholds (0-100 scale)
MODERATE_THRESHOLD = 50
STRONG_THRESHOLD = 80

# Curated list of frequently breached/common passwords (stored lowercase).
COMMON_PASSWORDS: frozenset[str] = frozenset({
    "password",
    "password1",
    "password123",
    "passw0rd",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "123123",
    "111111",
    "000000",
    "654321",
    "qwerty",
    "qwerty123",
    "qwertyuiop",
    "abc123",
    "admin",
    "admin123",
    "administrator",
    "letmein",
    "welcome",
    "welcome1",
    "monkey",
    "dragon",
    "baseball",
    "football",
    "iloveyou",
    "trustno1",
    "sunshine",
    "princess",
    "starwars",
    "shadow",
    "master",
    "michael",
    "jennifer",
    "jordan",
    "superman",
    "batman",
    "freedom",
    "whatever",
    "secret",
    "pass123",
    "changeme",
    "default",
    "guest",
    "root",
    "toor",
    "test",
    "testing",
    "login",
    "access",
    "charlie",
    "donald",
    "ashley",
    "bailey",
    "zaq12wsx",
    "qazwsx",
    "1q2w3e4r",
    "1qaz2wsx",
})

KEYBOARD_WALKS: tuple[str, ...] = (
    "qwerty",
    "asdfgh",
    "zxcvbn",
    "qazwsx",
    "1q2w3e",
    "poiuyt",
    "lkjhgf",
    "mnbvcx",
)

# Wordlist for generating memorable, high-entropy passphrases via `secrets`.
PASSPHRASE_WORDS: tuple[str, ...] = (
    "amber", "anchor", "apple", "arctic", "arrow", "atlas", "autumn", "badge",
    "bamboo", "beacon", "breeze", "bridge", "canyon", "cedar", "cipher", "cloud",
    "cobalt", "compass", "copper", "coral", "cosmos", "crater", "crystal", "delta",
    "desert", "dolphin", "ember", "emerald", "falcon", "feather", "fjord", "forest",
    "fossil", "galaxy", "glacier", "granite", "harbor", "harvest", "horizon", "island",
    "jasper", "juniper", "lantern", "meadow", "meteor", "mirage", "monsoon", "nebula",
    "nectar", "obsidian", "octave", "orchid", "origin", "osprey", "oxygen", "panther",
    "pebble", "phoenix", "pioneer", "planet", "prism", "quartz", "quiver", "raven",
    "redwood", "ripple", "river", "rocket", "saffron", "sequoia", "shadow", "shield",
    "silver", "solstice", "sparrow", "spectrum", "summit", "thunder", "timber", "topaz",
    "torrent", "tundra", "velvet", "vertex", "voyage", "walnut", "whisper", "willow",
    "zephyr", "zenith",
)

SYMBOL_ALPHABET = "!@#$%^&*()-_=+[]{}:;,.?"


@dataclass(frozen=True)
class CriterionResult:
    """Evaluation outcome for a single password security criterion."""

    key: str
    label: str
    passed: bool
    points: int
    max_points: int
    detail: str


@dataclass(frozen=True)
class AnalysisResult:
    """Complete, explainable password strength evaluation result."""

    score: int
    rating: str
    entropy_bits: float
    crack_time_estimate: str
    criteria: tuple[CriterionResult, ...]
    summary: str
    suggestions: tuple[str, ...]
    is_reused: bool

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation."""
        return {
            "score": self.score,
            "rating": self.rating,
            "entropy_bits": self.entropy_bits,
            "crack_time_estimate": self.crack_time_estimate,
            "summary": self.summary,
            "is_reused": self.is_reused,
            "criteria": [asdict(item) for item in self.criteria],
            "suggestions": list(self.suggestions),
        }


def estimate_entropy_bits(password: str) -> float:
    """Estimate character-pool entropy in bits: length * log2(pool_size).

    Note: This is an upper-bound estimate assuming uniform character selection;
    predictable patterns and dictionary words reduce real-world entropy sharply.
    """
    if not password:
        return 0.0

    pool_size = 0
    if any(ch.islower() for ch in password):
        pool_size += 26
    if any(ch.isupper() for ch in password):
        pool_size += 26
    if any(ch.isdigit() for ch in password):
        pool_size += 10
    if any(not ch.isalnum() for ch in password):
        pool_size += len(SYMBOL_ALPHABET)

    if pool_size == 0:
        return 0.0
    return round(len(password) * math.log2(pool_size), 1)


def estimate_crack_time(entropy_bits: float, is_common: bool, is_reused: bool) -> str:
    """Return an educational offline-attack crack-time estimate (~10^10 guesses/sec)."""
    if is_common or is_reused or entropy_bits < 28:
        return "Instant (< 1 second)"
    # Average search is half the keyspace: 2^(entropy - 1) / 10^10 seconds.
    seconds = (2 ** max(0.0, entropy_bits - 1.0)) / 1e10
    if seconds < 1:
        return "< 1 second"
    if seconds < 60:
        return f"~{int(seconds)} seconds"
    if seconds < 3600:
        return f"~{int(seconds // 60)} minutes"
    if seconds < 86400:
        return f"~{int(seconds // 3600)} hours"
    if seconds < 86400 * 365:
        return f"~{int(seconds // 86400)} days"
    years = seconds / (86400 * 365)
    if years < 1000:
        return f"~{int(years)} years"
    if years < 1_000_000:
        return f"~{int(years // 1000)}k years"
    return "Centuries (1M+ years)"


def _is_common_password(password: str) -> tuple[bool, str | None]:
    """Check if the password matches a common password directly or with trivial suffixes."""
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True, f"Matches a well-known breached password ('{lowered}')."

    # Detect trivial variations such as "Password123!" or "qwerty99".
    stripped = re.sub(r"[\d\W_]+$", "", lowered)
    stripped = re.sub(r"^[\d\W_]+", "", stripped)
    if stripped and len(stripped) >= 4 and stripped in COMMON_PASSWORDS:
        return (
            True,
            f"Built from the common base word '{stripped}' with trivial digits/symbols added.",
        )

    return False, None


def _find_predictable_patterns(password: str) -> list[str]:
    """Detect repeated characters, sequential runs, keyboard walks, and low diversity."""
    findings: list[str] = []
    lowered = password.lower()

    if re.search(r"(.)\1{2,}", password):
        findings.append("contains 3 or more repeated characters in a row")

    # Check ascending/descending ASCII runs of length >= 4 (e.g., "1234", "abcd").
    for idx in range(len(lowered) - 3):
        window = lowered[idx : idx + 4]
        if all(ch.isalnum() for ch in window):
            diffs = [ord(window[i + 1]) - ord(window[i]) for i in range(3)]
            if diffs == [1, 1, 1] or diffs == [-1, -1, -1]:
                findings.append(f"contains sequential pattern '{password[idx : idx + 4]}'")
                break

    for walk in KEYBOARD_WALKS:
        if walk in lowered or walk[::-1] in lowered:
            findings.append(f"contains keyboard walk '{walk}'")
            break

    if password:
        unique_ratio = len(set(password)) / len(password)
        if len(set(password)) < 4 or unique_ratio < 0.5:
            findings.append("has low character diversity (too many repeated characters)")

    return findings


def _secure_shuffle(chars: list[str]) -> list[str]:
    """Shuffle characters using Fisher-Yates backed by `secrets.randbelow`."""
    items = list(chars)
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]
    return items


def _generate_random_password(length: int = STRONG_LENGTH) -> str:
    """Generate a high-entropy random password guaranteeing all 4 character classes."""
    if length < 8:
        raise ValueError("Generated password length must be at least 8 characters.")

    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(SYMBOL_ALPHABET),
    ]
    full_alphabet = (
        string.ascii_lowercase
        + string.ascii_uppercase
        + string.digits
        + SYMBOL_ALPHABET
    )
    remaining = [secrets.choice(full_alphabet) for _ in range(length - len(required))]
    return "".join(_secure_shuffle(required + remaining))


def _generate_passphrase(word_count: int = 4) -> str:
    """Generate a memorable multi-word passphrase with random separator and suffix."""
    words = [secrets.choice(PASSPHRASE_WORDS).capitalize() for _ in range(word_count)]
    separator = secrets.choice("-_.")
    digits = f"{secrets.randbelow(90) + 10}"
    symbol = secrets.choice("!@#$%&*?")
    return f"{separator.join(words)}{separator}{digits}{symbol}"


def generate_strong_suggestions(count: int = 3) -> tuple[str, ...]:
    """Generate `count` strong password alternatives using the `secrets` CSPRNG."""
    suggestions: list[str] = []
    for idx in range(count):
        # Mix random high-entropy passwords with a Diceware-style passphrase.
        if idx == count - 1 and count >= 2:
            suggestions.append(_generate_passphrase())
        else:
            suggestions.append(_generate_random_password(STRONG_LENGTH))
    return tuple(suggestions)


def analyze_password(
    password: str,
    *,
    reuse_checker: Callable[[str], bool] | None = None,
    suggestion_count: int = 3,
) -> AnalysisResult:
    """Evaluate password strength across length, complexity, uniqueness, and reuse.

    Args:
        password: The raw user-entered password to evaluate.
        reuse_checker: Optional callback returning True if `password` matches a
            previously stored password hash. Injected to keep this module pure.
        suggestion_count: Number of strong alternatives to suggest when Weak.

    Returns:
        An `AnalysisResult` containing numeric score (0-100), rating
        ("Weak", "Moderate", or "Strong"), per-criterion explanations,
        estimated entropy, and CSPRNG-generated suggestions when needed.
    """
    criteria: list[CriterionResult] = []
    length = len(password)

    # 1. Length (max 35 points)
    if length >= STRONG_LENGTH:
        length_pts, length_passed = 35, True
        length_detail = f"Length is {length} characters (>= {STRONG_LENGTH} recommended for high resistance)."
    elif length >= RECOMMENDED_LENGTH:
        length_pts, length_passed = 25, True
        length_detail = f"Length is {length} characters (meets {RECOMMENDED_LENGTH}+ target; {STRONG_LENGTH}+ is even stronger)."
    elif length >= MIN_LENGTH:
        length_pts, length_passed = 15, True
        length_detail = f"Length is {length} characters (meets minimum {MIN_LENGTH}, but {RECOMMENDED_LENGTH}+ is recommended)."
    else:
        length_pts, length_passed = 0, False
        length_detail = f"Too short ({length} characters). Use at least {MIN_LENGTH} characters ({RECOMMENDED_LENGTH}+ recommended)."

    criteria.append(
        CriterionResult(
            key="length",
            label="Password Length",
            passed=length_passed,
            points=length_pts,
            max_points=35,
            detail=length_detail,
        )
    )

    # 2. Character Variety / Complexity (4 classes x 10 points = 40 points)
    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() for ch in password)

    class_checks = [
        ("lowercase", "Lowercase Letters (a-z)", has_lower, "Includes lowercase letters.", "Add at least one lowercase letter (a-z)."),
        ("uppercase", "Uppercase Letters (A-Z)", has_upper, "Includes uppercase letters.", "Add at least one uppercase letter (A-Z)."),
        ("digits", "Digits (0-9)", has_digit, "Includes numeric digits.", "Add at least one digit (0-9)."),
        ("symbols", "Special Characters (!@#$...)", has_symbol, "Includes special symbol characters.", "Add at least one special character (e.g., !, @, #, $)."),
    ]
    for key, label, passed, ok_msg, fail_msg in class_checks:
        criteria.append(
            CriterionResult(
                key=key,
                label=label,
                passed=passed,
                points=10 if passed else 0,
                max_points=10,
                detail=ok_msg if passed else fail_msg,
            )
        )

    # 3. Common-password check (10 points)
    is_common, common_reason = _is_common_password(password)
    criteria.append(
        CriterionResult(
            key="common_password",
            label="Not a Common Password",
            passed=not is_common,
            points=0 if is_common else 10,
            max_points=10,
            detail=(
                common_reason
                if is_common and common_reason
                else "Not found in the built-in common-password dictionary."
            ),
        )
    )

    # 4. Uniqueness & Pattern Resistance (15 points)
    patterns = _find_predictable_patterns(password)
    pattern_passed = bool(password) and len(patterns) == 0
    if not password:
        pattern_detail = "No characters entered to evaluate uniqueness."
        pattern_pts = 0
    elif pattern_passed:
        unique_count = len(set(password))
        pattern_detail = f"Good character uniqueness ({unique_count} distinct characters) with no sequential or keyboard patterns."
        pattern_pts = 15
    else:
        pattern_detail = "Predictable structure detected: " + "; ".join(patterns) + "."
        pattern_pts = 5 if len(patterns) == 1 else 0

    criteria.append(
        CriterionResult(
            key="uniqueness",
            label="Uniqueness & Pattern Resistance",
            passed=pattern_passed,
            points=pattern_pts,
            max_points=15,
            detail=pattern_detail,
        )
    )

    # 5. Optional Reuse Prevention Check
    is_reused = bool(reuse_checker(password)) if (reuse_checker and password) else False
    if reuse_checker is not None:
        criteria.append(
            CriterionResult(
                key="not_reused",
                label="Not Previously Used",
                passed=not is_reused,
                points=0,
                max_points=0,
                detail=(
                    "Matches a previously stored password hash. Choose a fresh password you have not used before."
                    if is_reused
                    else "Does not match any previously stored password hash."
                ),
            )
        )

    raw_score = sum(c.points for c in criteria)

    # Enforce hard security caps for critical failures so weak passwords cannot
    # masquerade as Strong via length/symbol padding alone.
    if is_reused:
        score = min(raw_score, 25)
    elif is_common:
        score = min(raw_score, 35)
    elif length < MIN_LENGTH:
        score = min(raw_score, 40)
    else:
        score = min(raw_score, 100)

    if is_reused or is_common or length < MIN_LENGTH or score < MODERATE_THRESHOLD:
        rating = "Weak"
    elif score < STRONG_THRESHOLD or length < RECOMMENDED_LENGTH:
        rating = "Moderate"
    else:
        rating = "Strong"

    if is_reused:
        summary = (
            "Weak (Reused): This password matches a previously used password in the database. "
            "Reusing passwords increases risk if an older credential is compromised."
        )
    elif is_common:
        summary = (
            "Weak (Common Password): Attackers test common passwords and simple variations first "
            "in dictionary and credential-stuffing attacks."
        )
    elif rating == "Weak":
        summary = (
            "Weak: This password is too short or lacks enough variety and unpredictability "
            "to resist brute-force or guessing attacks."
        )
    elif rating == "Moderate":
        summary = (
            "Moderate: Reasonable baseline, but increasing length (12-16+ characters) or adding "
            "missing character types will substantially improve resistance."
        )
    else:
        summary = (
            "Strong: Good length, broad character diversity, and no obvious patterns or common-password matches."
        )

    suggestions = generate_strong_suggestions(suggestion_count) if rating == "Weak" else ()
    entropy_bits = estimate_entropy_bits(password)

    return AnalysisResult(
        score=score,
        rating=rating,
        entropy_bits=entropy_bits,
        crack_time_estimate=estimate_crack_time(entropy_bits, is_common, is_reused),
        criteria=tuple(criteria),
        summary=summary,
        suggestions=suggestions,
        is_reused=is_reused,
    )
