"""
``social:begin`` and ``social:complete`` (SOCIAL_AUTH_URL_NAMESPACE "social"), served by Pro's wrappers.

Only these two: social_django's idp-launch, app-launch and disconnect views are not mounted.
"""
from django.urls import path

from dojo.pro.identity.sso import views

app_name = "social"

urlpatterns = [
    path("login/<str:backend>/", views.begin, name="begin"),
    path("complete/<str:backend>/", views.complete, name="complete"),
]
