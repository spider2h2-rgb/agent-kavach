"""Management command to verify MySQL/DB connectivity and inspect the `user` table schema safely."""

from __future__ import annotations

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, connection

from console.models import KavachUser


class Command(BaseCommand):
    help = "Verify database connection and inspect the `user` table schema without printing passwords."
    requires_system_checks: list[str] = []

    def handle(self, *args, **options) -> None:
        db_cfg = settings.DATABASES["default"]
        engine = db_cfg.get("ENGINE", "")
        name = db_cfg.get("NAME", "")
        host = db_cfg.get("HOST", "")
        port = db_cfg.get("PORT", "")

        self.stdout.write(f"DB Engine: {engine}")
        self.stdout.write(f"DB Name:   {name}")
        if "mysql" in engine:
            self.stdout.write(f"MySQL Host: {host}:{port}")

        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
                tables = connection.introspection.table_names(cursor)
                self.stdout.write(self.style.SUCCESS("Database connection OK."))
                self.stdout.write(f"Tables found ({len(tables)}): {', '.join(tables) if tables else '(none)'}")

                if "user" not in tables:
                    self.stdout.write(
                        self.style.WARNING(
                            "Table `user` was not found in this database. "
                            "Ensure `AGENTGUARD_DB_ENGINE=mysql` and `MYSQL_DATABASE=agent-kavach` are configured."
                        )
                    )
                    return

                desc = connection.introspection.get_table_description(cursor, "user")
                col_names = [col.name for col in desc]
                self.stdout.write(f"Table `user` columns: {', '.join(col_names)}")

            user_count = KavachUser.objects.count()
            self.stdout.write(
                self.style.SUCCESS(f"Kavach `user` rows: {user_count} (password values redacted)")
            )
        except DatabaseError as exc:
            raise CommandError(
                f"Database connection failed: {exc}. "
                "Start MySQL on 127.0.0.1:3306 (or check host/port/user/password in .env) and retry."
            ) from exc
