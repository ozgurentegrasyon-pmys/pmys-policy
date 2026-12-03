from django.urls import path

from . import views


urlpatterns = [
    path("summary", views.summary),
    path("agent/heartbeat", views.heartbeat),
    path("agent/result", views.result),
]
