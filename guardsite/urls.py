"""Root URL configuration for guardsite."""

from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from console.views import RateLimitedLoginView, register_view

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/login/", RateLimitedLoginView.as_view(), name="login"),
    path("accounts/register/", register_view, name="register"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("", include("console.urls")),
]
