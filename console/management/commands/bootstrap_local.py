"""Management command to bootstrap local dev DB and superuser without seeding demo data."""

from __future__ import annotations

import os

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Run migrations and create local dev superuser when empty (DEBUG=True only; no demo data seeded)."

    def handle(self, *args, **options) -> None:
        call_command("migrate", interactive=False, verbosity=0)

        user_model = get_user_model()
        if settings.DEBUG and user_model.objects.count() == 0:
            dev_password = os.environ.get("AGENTGUARD_DEV_PASSWORD", "admin123")
            user_model.objects.create_superuser(
                username="admin",
                email="admin@localhost",
                password=dev_password,
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"Created local dev superuser 'admin' (password: {dev_password}). "
                    "Change this password before any non-local deployment."
                )
            )
        elif not settings.DEBUG and user_model.objects.count() == 0:
            self.stdout.write(
                self.style.WARNING(
                    "DEBUG=False: skipping default dev user creation. Run 'python manage.py createsuperuser'."
                )
            )

        self.stdout.write("Database migrated and ready (no demo data seeded).")
