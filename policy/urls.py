from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .target_views import targets
from .views import (
    PolicyTypeViewSet,
    PolicyViewSet,
    PolicyAssignmentViewSet,
    PolicyLogViewSet,
    ClientPolicyLogViewSet,
)

app_name = "policy"
router = DefaultRouter()
router.register("policy_types", PolicyTypeViewSet)
router.register("policies", PolicyViewSet)
router.register("policy_assignments", PolicyAssignmentViewSet)
router.register("policy_logs", PolicyLogViewSet)
router.register("client_policy_logs", ClientPolicyLogViewSet, basename="client_policy_log")
urlpatterns = [path("targets/", targets), path("", include(router.urls))]
