from django.apps import AppConfig
from django.core.cache import caches
from django.core.checks import Tags, Warning, register

from django_tripwire.core import setting


class TripwireConfig(AppConfig):
    name = "django_tripwire"
    verbose_name = "Tripwire"

    def ready(self):
        register(Tags.security, deploy=True)(deploy_checks)


def deploy_checks(**kwargs):
    backend = type(caches[setting("TRIPWIRE_CACHE")]).__name__
    if backend == "DummyCache":
        return [
            Warning(
                "The tripwire's cache is a dummy cache: nothing is counted,"
                " nobody is ever banned.",
                hint="Point TRIPWIRE_CACHE at a real cache.",
                id="django_tripwire.W001",
            )
        ]
    if backend == "LocMemCache":
        return [
            Warning(
                "The tripwire's cache is the local memory cache: every"
                " process counts strikes and bans on its own.",
                hint="Point TRIPWIRE_CACHE at a cache all processes share.",
                id="django_tripwire.W002",
            )
        ]
    return []
