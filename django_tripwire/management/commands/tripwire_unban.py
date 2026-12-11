from django.core.management.base import BaseCommand, CommandError

from django_tripwire.core import unban


class Command(BaseCommand):
    help = "Lift the tripwire's ban of an address (an IPv6 address lifts its /64)."

    def add_arguments(self, parser):
        parser.add_argument("address")

    def handle(self, address, **options):
        try:
            lifted = unban(address)
        except ValueError as exc:
            raise CommandError(exc) from exc
        self.stdout.write(
            f"Unbanned {address}." if lifted else f"{address} was not banned."
        )
