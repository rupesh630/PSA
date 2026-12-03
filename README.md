# Password Strength Analyzer (Django)

A minimal, learning-focused Django implementation of a **Password Strength Analyzer** that evaluates password length, complexity, uniqueness, and reuse history, and generates cryptographically secure alternatives when a password is weak.

## Project Structure

- `config/` — Django project settings (`settings.py`) and root URL routing (`urls.py`).
- `analyzer/services.py` — Pure, framework-independent evaluation engine (`analyze_password`), entropy estimator, pattern/common-password detectors, and `secrets`-based password/passphrase generator (`generate_strong_suggestions`).
- `analyzer/models.py` — `PasswordHistory` model storing salted password hashes via Django's `make_password()` / `check_password()`.
- `analyzer/forms.py` — `PasswordCheckForm` preserving leading/trailing whitespace (`strip=False`).
- `analyzer/views.py` — HTML form view (`/`), history reset view (`/clear-history/`), and JSON endpoint (`/api/analyze/`).
- `analyzer/templates/analyzer/index.html` — Web interface with score meter, plain-language criteria breakdown, secure suggestions, and security notes.

## Quick Start

```powershell
python manage.py makemigrations
python manage.py migrate
python manage.py runserver
```

Open `http://127.0.0.1:8000/` in a browser, or query the JSON API:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/analyze/ `
  -ContentType "application/json" `
  -Body '{"password": "Password123!", "save_to_history": false}'
```

## Assumptions Made

1. **Interface**: Provides both an interactive Django HTML interface (`/`) and a JSON endpoint (`/api/analyze/`) so it can be explored visually or programmatically.
2. **Scoring & Thresholds (0–100 scale)**:
   - **Length (35 pts)**: `< 8` = 0 pts, `8–11` = 15 pts, `12–15` = 25 pts, `>= 16` = 35 pts.
   - **Character Variety (40 pts)**: 10 pts each for lowercase (`a-z`), uppercase (`A-Z`), digits (`0-9`), and symbols.
   - **Common-Password Check (10 pts)**: Checks exact matches and common base words with trivial trailing/leading digits or symbols (e.g., `Password123!`).
   - **Uniqueness & Pattern Resistance (15 pts)**: Penalizes repeated runs (`aaa`), sequential ASCII runs (`1234`, `abcd`), keyboard walks (`qwerty`), and low unique-character diversity (`< 4` unique chars or `< 50%` uniqueness ratio).
   - **Classification**: `Weak` (`0–49`, or length `< 8`, or common password, or reused), `Moderate` (`50–79` or length `< 12`), `Strong` (`80–100` with length `>= 12`, non-common, and non-reused).
3. **Password History Scope**: Because user authentication/registration is out of scope, `PasswordHistory` maintains a global SQLite table of previously stored hashes rather than per-user histories. Only `Moderate` or `Strong` non-reused passwords are saved when the user opts in (`save_to_history`), and a **Clear History** button is provided for experimentation.

## Security & Cryptography Concepts Applied

- **Length & Character Pool Entropy**: Password search space scales as $R^L$ (where $R$ is the character pool size and $L$ is length). Length contributes exponentially more resistance than complexity alone.
- **Common-Password & Predictable-Pattern Detection**: Attackers prioritize leaked credential lists, dictionary words with common suffixes (`123`, `!`), keyboard walks, and sequences before attempting brute force.
- **CSPRNG (`secrets`) vs. PRNG (`random`)**: `generate_strong_suggestions()` uses Python's `secrets` module (`secrets.choice`, `secrets.randbelow`) backed by the OS cryptographically secure random number generator, avoiding predictable Mersenne Twister (`random`) state.
- **Salted, Key-Stretched Hashing for History**: `PasswordHistory` never stores plaintext passwords. It uses Django's `make_password()` (PBKDF2-HMAC-SHA256 with a unique random salt and high iteration count per entry), defending against plaintext leaks, rainbow tables, and fast GPU cracking. Verification uses `check_password()` in constant time.
