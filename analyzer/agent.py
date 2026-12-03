"""Intelligent rule-based Password Advisor Agent.

Inspects an `AnalysisResult` and structural password characteristics to produce
prioritized, plain-language improvement steps with estimated score impact.
Kept pure and deterministic (aside from optional `secrets`-backed upgrade
examples) so it is easy to test and requires no external API keys.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import secrets
import string

from .services import AnalysisResult, RECOMMENDED_LENGTH, STRONG_LENGTH, SYMBOL_ALPHABET


@dataclass(frozen=True)
class AdviceStep:
    """A single prioritized improvement recommendation from the advisor agent."""

    priority: str  # "Critical" | "High" | "Medium" | "Tip"
    title: str
    action: str
    impact: str


@dataclass(frozen=True)
class AdvisorReport:
    """Structured coaching output produced by `PasswordAdvisorAgent`."""

    headline: str
    projected_score: int
    steps: tuple[AdviceStep, ...]
    enhanced_example: str | None = None

    def to_dict(self) -> dict:
        """Return a JSON-serializable representation of the advisor report."""
        return {
            "headline": self.headline,
            "projected_score": self.projected_score,
            "steps": [asdict(step) for step in self.steps],
            "enhanced_example": self.enhanced_example,
        }


class PasswordAdvisorAgent:
    """Analyzes evaluation gaps and coaches the user toward a Strong password."""

    def advise(self, password: str, result: AnalysisResult) -> AdvisorReport:
        """Generate prioritized improvement suggestions for `password`."""
        criteria_map = {c.key: c for c in result.criteria}
        steps: list[AdviceStep] = []
        length = len(password)

        # 1. Critical policy & dictionary blockers
        if result.is_reused:
            steps.append(
                AdviceStep(
                    priority="Critical",
                    title="Replace reused password",
                    action=(
                        "This password matches an entry already in your history. "
                        "Discard it and choose a completely new password or passphrase."
                    ),
                    impact="Removes reuse cap",
                )
            )

        common_crit = criteria_map.get("common_password")
        if common_crit and not common_crit.passed:
            steps.append(
                AdviceStep(
                    priority="Critical",
                    title="Stop using a common dictionary base",
                    action=(
                        "Attackers crack common words and simple suffixes like '123!' "
                        "in seconds. Switch to 4 unrelated random words or a 16-char random string."
                    ),
                    impact="Removes common-password cap",
                )
            )

        # 2. Length improvements
        if length < RECOMMENDED_LENGTH:
            needed = RECOMMENDED_LENGTH - length
            steps.append(
                AdviceStep(
                    priority="High" if length < 8 else "Medium",
                    title=f"Extend length to at least {RECOMMENDED_LENGTH} characters",
                    action=(
                        f"Add {needed} more character{'s' if needed != 1 else ''} "
                        f"(aim for {STRONG_LENGTH}+ for maximum brute-force resistance)."
                    ),
                    impact=f"+{35 - criteria_map['length'].points} pts max",
                )
            )
        elif length < STRONG_LENGTH:
            needed = STRONG_LENGTH - length
            steps.append(
                AdviceStep(
                    priority="Medium",
                    title=f"Reach {STRONG_LENGTH} characters for top length score",
                    action=(
                        f"Adding {needed} more character{'s' if needed != 1 else ''} "
                        "pushes your length score to the full 35/35."
                    ),
                    impact="+10 pts",
                )
            )

        # 3. Missing character classes
        missing_classes: list[str] = []
        class_labels = {
            "lowercase": "lowercase letters (a-z)",
            "uppercase": "uppercase letters (A-Z)",
            "digits": "numbers (0-9)",
            "symbols": "special symbols (!@#$...)",
        }
        for key, label in class_labels.items():
            crit = criteria_map.get(key)
            if crit and not crit.passed:
                missing_classes.append(label)

        if missing_classes:
            pts_gain = len(missing_classes) * 10
            steps.append(
                AdviceStep(
                    priority="High" if len(missing_classes) >= 2 else "Medium",
                    title="Expand character variety",
                    action="Include " + ", ".join(missing_classes) + " to enlarge the search pool.",
                    impact=f"+{pts_gain} pts",
                )
            )

        # 4. Predictable patterns & uniqueness
        uniq_crit = criteria_map.get("uniqueness")
        if uniq_crit and not uniq_crit.passed:
            steps.append(
                AdviceStep(
                    priority="High",
                    title="Break predictable sequences or repeats",
                    action=(
                        "Avoid keyboard walks (e.g., 'qwerty'), ascending/descending runs "
                        "('1234', 'abcd'), and repeated characters ('aaa')."
                    ),
                    impact=f"+{15 - uniq_crit.points} pts",
                )
            )

        # 5. Operational security tips when already Strong (or as final polish)
        if not steps:
            steps.append(
                AdviceStep(
                    priority="Tip",
                    title="Keep it unique per service",
                    action="This password meets all strength checks. Store it in a password manager and never reuse it across sites.",
                    impact="Best practice",
                )
            )
            steps.append(
                AdviceStep(
                    priority="Tip",
                    title="Pair with Multi-Factor Authentication (MFA)",
                    action="Even a 100/100 password benefits from MFA to protect against phishing or credential leaks.",
                    impact="Defense in depth",
                )
            )
            headline = "Excellent work! Your password is Strong—here is how to keep it protected."
            projected = result.score
            enhanced_example = None
        else:
            if result.rating == "Weak":
                headline = (
                    f"I found {len(steps)} key improvement{'s' if len(steps) != 1 else ''} "
                    "to turn this Weak password into a Strong one."
                )
            else:
                headline = (
                    f"You're close! Apply {len(steps)} targeted tweak{'s' if len(steps) != 1 else ''} "
                    "to reach a Strong rating."
                )
            projected = 100
            enhanced_example = self._build_enhanced_example(password, result, missing_classes)

        return AdvisorReport(
            headline=headline,
            projected_score=projected,
            steps=tuple(steps),
            enhanced_example=enhanced_example,
        )

    def _build_enhanced_example(
        self,
        password: str,
        result: AnalysisResult,
        missing_classes: list[str],
    ) -> str | None:
        """For Moderate passwords, show a CSPRNG-strengthened variation; for Weak,
        avoid patching broken/common passwords so users switch to a fresh one.
        """
        if result.rating != "Moderate" or not password:
            return None

        additions: list[str] = []
        if "uppercase letters (A-Z)" in missing_classes:
            additions.append(secrets.choice(string.ascii_uppercase))
        if "lowercase letters (a-z)" in missing_classes:
            additions.append(secrets.choice(string.ascii_lowercase))
        if "numbers (0-9)" in missing_classes:
            additions.append(secrets.choice(string.digits))
        if "special symbols (!@#$...)" in missing_classes:
            additions.append(secrets.choice(SYMBOL_ALPHABET))

        candidate = password + "".join(additions)
        pool = string.ascii_letters + string.digits + SYMBOL_ALPHABET
        while len(candidate) < STRONG_LENGTH:
            candidate += secrets.choice(pool)
        return candidate
