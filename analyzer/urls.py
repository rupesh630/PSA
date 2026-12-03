"""URL routing for the analyzer app."""

from django.urls import path

from . import views

app_name = "analyzer"

urlpatterns = [
    path("", views.index, name="index"),
    path("add-used-password/", views.add_used_password, name="add_used_password"),
    path("clear-history/", views.clear_history, name="clear_history"),
    path("api/analyze/", views.analyze_api, name="analyze_api"),
]
