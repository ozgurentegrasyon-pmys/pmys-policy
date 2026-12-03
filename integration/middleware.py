import secrets

from django.conf import settings
from django.contrib.auth import get_user_model
from django.http import JsonResponse


class GatewayMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path in {"/health", "/health/"}:
            return self.get_response(request)
        token = request.headers.get("X-PMYS-Internal", "")
        expected = settings.PMYS_INTERNAL_TOKEN
        if expected and secrets.compare_digest(token, expected):
            request.user = get_user_model().objects.get(username="pmys-gateway")
            request.pmys_actor = request.headers.get("X-PMYS-User", "pmys")
            request._dont_enforce_csrf_checks = True
            return self.get_response(request)
        return JsonResponse({"detail": "Authenticated PMYS gateway required"}, status=403)
