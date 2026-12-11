from django.conf import settings
from django.http import HttpResponseForbidden
from django.utils.module_loading import import_string
from django.utils.translation import gettext as _

from django_tripwire.core import (
    client_ip,
    client_network,
    is_allowlisted,
    is_banned,
    setting,
    signature,
    strike,
)


def banned_view(request):
    """The default response to a banned client: an unmistakable 403."""
    return HttpResponseForbidden(
        _(
            "Your address has been blocked because of requests probing this"
            " site for vulnerabilities. The block is temporary."
        ),
        content_type="text/plain; charset=utf-8",
    )


def _banned_response(request):
    view = getattr(settings, "TRIPWIRE_BANNED_VIEW", None)
    if isinstance(view, str):
        view = import_string(view)
    return (view or banned_view)(request)


def tripwire_middleware(get_response):
    """Put it near the top of ``MIDDLEWARE``: a banned client gets nothing."""

    def middleware(request):
        if not setting("TRIPWIRE_ENABLED"):
            return get_response(request)
        try:
            address = client_ip(request)
            network = client_network(address)
        except (KeyError, ValueError):
            return get_response(request)
        if is_allowlisted(address):
            return get_response(request)

        if is_banned(network):
            return _banned_response(request)
        if (reason := signature(request)) and strike(network, request, reason):
            return _banned_response(request)
        return get_response(request)

    return middleware
