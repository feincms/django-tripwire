"""Recognize probes, count strikes, ban clients.

Requests nobody but a vulnerability scanner sends -- a ``.php`` script on a
Django site, ``/.env``, path traversal, SQL injection in the query string, a
scanner's user agent -- are strikes. ``TRIPWIRE_STRIKES`` of them within
``TRIPWIRE_WINDOW`` seconds ban the client for ``TRIPWIRE_BAN`` seconds.

The signatures are kept to things a visitor can't send by accident: one
corporate network's visitors often share a single address, and banning it
locks all of them out.
"""

import ipaddress
import logging
import re
from urllib.parse import unquote_plus

from django.conf import settings
from django.core.cache import caches
from django.utils.module_loading import import_string

from django_tripwire.signals import client_banned


logger = logging.getLogger("django_tripwire")

PATH_SIGNATURES = re.compile(
    r"""
    \.(php\d?|asp|aspx|jsp|cgi|pl|env|ini|sql|bak|old|swp)(/|$)
    | (^|/)\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker|ds_store)
    | (^|/)(wp-admin|wp-login|wp-content|wp-includes|xmlrpc|phpmyadmin|pma
           |cgi-bin|server-status|actuator|boaform|hnap1|vendor/phpunit)(/|$|\.)
    | \.\./ | \.\.\\
    | /etc/passwd | win\.ini
    """,
    re.IGNORECASE | re.VERBOSE,
)

QUERY_SIGNATURES = re.compile(
    r"""
    union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select
    | \b(sleep|benchmark|pg_sleep|waitfor\s+delay)\b\s*[('"]
    | '\s*(or|and)\s+'?\d+'?\s*=\s*'?\d
    | <\s*script | javascript: | \bon(error|load)\s*=
    | \$\{jndi:
    | \{\{\s*\d+\s*\*\s*\d+\s*\}\}
    | \.\./ | /etc/passwd | win\.ini
    """,
    re.IGNORECASE | re.VERBOSE,
)

USER_AGENT_SIGNATURES = re.compile(
    r"sqlmap|nikto|nuclei|wpscan|acunetix|nessus|openvas|zgrab|masscan|dirbuster"
    r"|gobuster|feroxbuster|ffuf|wfuzz|w3af|arachni|netsparker|joomscan",
    re.IGNORECASE,
)

DEFAULTS = {
    "TRIPWIRE_ENABLED": True,
    "TRIPWIRE_STRIKES": 3,
    "TRIPWIRE_WINDOW": 600,
    "TRIPWIRE_BAN": 3600,
    "TRIPWIRE_ALLOWLIST": [],
    "TRIPWIRE_CACHE": "default",
    "TRIPWIRE_CLIENT_IP": None,
    "TRIPWIRE_SIGNATURE": None,
    "TRIPWIRE_IPV6_PREFIX": 64,
}


def setting(name):
    return getattr(settings, name, DEFAULTS[name])


def _callable(name, default):
    value = setting(name)
    if value is None:
        return default
    return import_string(value) if isinstance(value, str) else value


def _cache():
    return caches[setting("TRIPWIRE_CACHE")]


def default_client_ip(request):
    return request.META["REMOTE_ADDR"]


def client_ip(request):
    """The client's address, from ``TRIPWIRE_CLIENT_IP`` or ``REMOTE_ADDR``.

    Behind a proxy, ``REMOTE_ADDR`` is the proxy: point the setting at a
    function which reads the address the proxy forwards. Mind that the
    leftmost ``X-Forwarded-For`` entry is the client's own invention unless
    the proxy replaces the header.
    """
    return _callable("TRIPWIRE_CLIENT_IP", default_client_ip)(request)


def client_network(address):
    """The address, or for IPv6 its /64 (``TRIPWIRE_IPV6_PREFIX``).

    An IPv6 client usually has a whole /64 to pick addresses from.
    """
    ip = ipaddress.ip_address(address)
    prefix = setting("TRIPWIRE_IPV6_PREFIX") if ip.version == 6 else 32
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)


def _ban_key(network):
    return f"tripwire:ban:{network}"


def _strikes_key(network):
    return f"tripwire:strikes:{network}"


def default_signature(request):
    """What gives the request away as a probe, or ``None``."""
    query = request.META.get("QUERY_STRING", "")
    # NUL bytes are null-byte injection (``shell.php%00.jpg``). Nothing
    # legitimate puts one into a URL or a header, and Django's form fields
    # reject them anyway. The body is not checked: binary uploads have them,
    # and reading it here would parse every request's body.
    if (
        "\x00" in request.path
        or "%00" in query
        or "\x00" in query
        or any("\x00" in value for value in request.headers.values())
    ):
        return "nul byte"
    if PATH_SIGNATURES.search(request.path):
        return "path"
    if query and QUERY_SIGNATURES.search(unquote_plus(query)):
        return "query"
    if USER_AGENT_SIGNATURES.search(request.headers.get("User-Agent", "")):
        return "user agent"
    return None


def signature(request):
    return _callable("TRIPWIRE_SIGNATURE", default_signature)(request)


def is_allowlisted(address):
    ip = ipaddress.ip_address(address)
    return any(
        ip in ipaddress.ip_network(network, strict=False)
        for network in setting("TRIPWIRE_ALLOWLIST")
    )


def is_banned(network):
    return _cache().get(_ban_key(network)) is not None


def strike(network, request, reason):
    """Count a strike against ``network``; ban it at the threshold.

    Returns whether the network is banned now.
    """
    cache = _cache()
    key = _strikes_key(network)
    window = setting("TRIPWIRE_WINDOW")
    cache.add(key, 0, window)
    try:
        strikes = cache.incr(key)
    except ValueError:  # Expired in between.
        cache.set(key, strikes := 1, window)

    logger.warning(
        "Tripwire strike %s for %s (%s): %s",
        strikes,
        network,
        reason,
        request.get_full_path()[:200],
    )
    if strikes >= setting("TRIPWIRE_STRIKES"):
        ban(network, request, reason)
        return True
    return False


def ban(network, request, reason):
    cache = _cache()
    cache.set(_ban_key(network), reason, setting("TRIPWIRE_BAN"))
    cache.delete(_strikes_key(network))
    # An error, so that error trackers (Sentry's logging integration, say)
    # report it.
    logger.error(
        "Tripwire banned %s for %s seconds (%s): %s %s, User-Agent %r",
        network,
        setting("TRIPWIRE_BAN"),
        reason,
        request.method,
        request.get_full_path()[:200],
        request.headers.get("User-Agent", "")[:200],
    )
    client_banned.send(sender=None, network=network, reason=reason, request=request)


def unban(address):
    """Lift the ban of ``address`` (or its /64). True if there was one."""
    network = client_network(address)
    cache = _cache()
    cache.delete(_strikes_key(network))
    return cache.delete(_ban_key(network))
