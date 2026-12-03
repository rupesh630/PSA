"""Views for the Password Strength Analyzer web interface and JSON API."""

import json

from django.contrib import messages
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST

from .agent import AdvisorReport, PasswordAdvisorAgent
from .forms import PasswordCheckForm, UsedPasswordForm
from .models import PasswordHistory
from .services import AnalysisResult, analyze_password

_ADVISOR_AGENT = PasswordAdvisorAgent()


def _maybe_store_password(
    raw_password: str,
    result: AnalysisResult,
    save_requested: bool,
) -> tuple[bool, str]:
    """Automatically persist a salted password hash for any newly analyzed password."""
    if not save_requested:
        return False, "Not registered in history (automatic registration unchecked)."
    if result.is_reused:
        return False, "Already registered in history (reuse detected)."

    PasswordHistory.record_password(raw_password)
    return True, "Automatically registered in password history as a salted cryptographic hash."


@require_http_methods(["GET", "POST"])
def index(request: HttpRequest) -> HttpResponse:
    """Render the password analyzer form and display evaluation results."""
    result: AnalysisResult | None = None
    advisor: AdvisorReport | None = None
    history_status: str | None = None
    saved_to_history = False

    if request.method == "POST":
        form = PasswordCheckForm(request.POST)
        if form.is_valid():
            raw_password = form.cleaned_data["password"]
            save_requested = form.cleaned_data["save_to_history"]

            result = analyze_password(
                raw_password,
                reuse_checker=PasswordHistory.is_reused,
            )
            advisor = _ADVISOR_AGENT.advise(raw_password, result)
            saved_to_history, history_status = _maybe_store_password(
                raw_password,
                result,
                save_requested,
            )
            # Re-bind a blank form so the submitted password is not echoed back.
            form = PasswordCheckForm(initial={"save_to_history": save_requested})
    else:
        form = PasswordCheckForm()

    recent_history = PasswordHistory.objects.all()[:5]
    history_count = PasswordHistory.objects.count()

    return render(
        request,
        "analyzer/index.html",
        {
            "form": form,
            "used_form": UsedPasswordForm(),
            "result": result,
            "advisor": advisor,
            "history_status": history_status,
            "saved_to_history": saved_to_history,
            "history_count": history_count,
            "recent_history": recent_history,
        },
    )


@require_POST
def add_used_password(request: HttpRequest) -> HttpResponse:
    """Store a salted hash of a previously used password so reuse checks catch it."""
    form = UsedPasswordForm(request.POST)
    if form.is_valid():
        raw_password = form.cleaned_data["used_password"]
        if PasswordHistory.is_reused(raw_password):
            messages.info(request, "That password is already in the used-password history.")
        else:
            PasswordHistory.record_password(raw_password)
            messages.success(request, "Added salted hash to used-password history. Analyze it above to test reuse detection.")
    else:
        messages.error(request, "Please enter a non-empty password to add to history.")
    return redirect("analyzer:index")


@require_POST
def clear_history(request: HttpRequest) -> HttpResponse:
    """Clear stored password history entries for classroom/demo resets."""
    deleted_count, _ = PasswordHistory.objects.all().delete()
    messages.info(request, f"Cleared {deleted_count} stored password hash(es) from history.")
    return redirect("analyzer:index")


@csrf_exempt  # Stateless evaluation endpoint; no user session/auth state is used.
@require_POST
def analyze_api(request: HttpRequest) -> JsonResponse:
    """JSON endpoint accepting {'password': str, 'save_to_history': bool}."""
    try:
        payload = json.loads(request.body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({"error": "Invalid JSON request body."}, status=400)

    if not isinstance(payload, dict):
        return JsonResponse({"error": "JSON body must be an object."}, status=400)

    raw_password = payload.get("password")
    if not isinstance(raw_password, str) or raw_password == "":
        return JsonResponse(
            {"error": "Field 'password' is required and must be a non-empty string."},
            status=400,
        )
    if len(raw_password) > 256:
        return JsonResponse(
            {"error": "Field 'password' must not exceed 256 characters."},
            status=400,
        )

    save_requested = bool(payload.get("save_to_history", False))
    result = analyze_password(raw_password, reuse_checker=PasswordHistory.is_reused)
    advisor = _ADVISOR_AGENT.advise(raw_password, result)
    saved, history_status = _maybe_store_password(raw_password, result, save_requested)

    response_data = result.to_dict()
    response_data["advisor"] = advisor.to_dict()
    response_data["saved_to_history"] = saved
    response_data["history_status"] = history_status
    response_data["history_count"] = PasswordHistory.objects.count()
    return JsonResponse(response_data, status=200)
