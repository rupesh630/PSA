"""Forms for submitting passwords to the Password Strength Analyzer."""

from django import forms


class PasswordCheckForm(forms.Form):
    """Form for evaluating a candidate password and optionally saving its hash."""

    password = forms.CharField(
        label="Password",
        required=True,
        strip=False,  # Preserve intentional leading/trailing spaces during analysis.
        max_length=256,
        widget=forms.PasswordInput(
            render_value=False,
            attrs={
                "id": "id_password",
                "placeholder": "Enter a password to evaluate...",
                "autocomplete": "new-password",
            },
        ),
    )
    save_to_history = forms.BooleanField(
        label="Automatically register analyzed password in history (salted hash only)",
        required=False,
        initial=True,
    )


class UsedPasswordForm(forms.Form):
    """Form for registering a previously used password hash into history."""

    used_password = forms.CharField(
        label="Previously Used Password",
        required=True,
        strip=False,
        max_length=256,
        widget=forms.PasswordInput(
            render_value=False,
            attrs={
                "id": "id_used_password",
                "placeholder": "Add an old/used password to test reuse...",
                "autocomplete": "off",
            },
        ),
    )
