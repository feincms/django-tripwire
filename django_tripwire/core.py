"""Recognize probes, count strikes, ban clients.

Requests nobody but a vulnerability scanner sends -- a ``.php`` script on a
Django site, ``/.env``, path traversal, XSS or SQL injection in the query
string, a scanner's user agent -- are strikes. ``TRIPWIRE_STRIKES`` of them within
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

# Paths which only exist on other software, or which nobody requests but a
# scanner looking for leaked files.
PROBED_PATHS = re.compile(
    r"""
    \.(php\d?|asp|aspx|jsp|cgi|pl|env|ini|sql|bak|old|swp)(/|$)
    | (^|/)\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker|ds_store|vscode
              |idea)
    | (^|/)(wp-admin|wp-login|wp-content|wp-includes|xmlrpc|phpmyadmin|pma
           |cgi-bin|server-status|actuator|boaform|hnap1|vendor/phpunit
           |web-inf|meta-inf|manager/html|jmx-console|_ignition|telescope
           |solr/admin)(/|$|\.)
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Attack payloads, by what they are after. They run against whatever a
# client sends, so each has to stay linear: no nested or adjacent
# quantifiers which can match the same text more than one way.
# ``tests/testapp/test_tripwire.py`` times them on hostile input.
#
# Attack payloads, by what they are after. Checked against the path, the
# query string, the Referer and User-Agent headers and, with
# ``django_tripwire.forms.check_form``, submitted form data -- free text
# typed by people, so each pattern needs syntax no sentence contains.
PAYLOADS = [
    (
        "xss",
        r"""
        <\s*+/?\s*+(script|iframe|object|embed|svg|img|body|details|math|base
                  |meta|link|style|video|audio|marquee|frameset|isindex)\b
        | ["'`]\s*+/?>\s*+<
        | (javascript|vbscript|livescript)\s*+:
        | data\s*+:\s*+text/html
        | [\s"'/;]on(error|load|mouseover|mouseenter|focus|blur|click|toggle
                   |begin|animationstart|pointerenter|pageshow|input|wheel)\s*+=
        | \b(alert|prompt|confirm)\s*+(\(\s*+(['"`]|document|window)|`)
        | \balert\s*+\(\s*+\d
        | document\s*+\.\s*+(cookie|domain|location|write)
        | string\s*+\.\s*+fromcharcode
        """,
    ),
    (
        "sql injection",
        r"""
        union(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)++
            (?:all(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)++)?select\b
        | \b(sleep|benchmark|pg_sleep)\s*+\(\s*+\d
        | waitfor\s++delay\s++'
        | ['"]\s*+(or|and|\|\||&&)\s++['"]?\w++['"]?\s*+(=|like)\s*+['"]?\w
        | \b(or|and)\s++\d++\s*+=\s*+\d++
        | ['"]\s*+(--|\#)\s*+$ | ['"]\s*+/\*
        | ;\s*+(drop|truncate|alter)\s++(table|database)\b
        | ;\s*+(delete\s++from|insert\s++into|update\s++\w++\s++set|shutdown)\b
        | information_schema | @@version | \bxp_cmdshell\b
        | \b(load_file|extractvalue|updatexml)\s*+\(
        | \binto\s++(out|dump)file\b
        """,
    ),
    (
        "command injection",
        r"""
        [;|&`]\s*+(cat|ls|wget|curl|nc|bash|sh)\s++[-/]
        | [;|&`]\s*+(id|whoami|uname|ifconfig|hostname)\s*+([;|&`]|$)
        | \$\(\s*+(id|whoami|uname|cat|curl|wget|sleep|nslookup)\b
        | \(\)\s*+\{\s*+:\s*+;\s*+\}
        """,
    ),
    (
        "template injection",
        r"""
        (\{\{|\$\{|\#\{|<%=?)\s*+\d++\s*+\*\s*+\d++\s*+(\}\}|\}|%>)
        | \{\{\s*+(config|request|self|settings)\b
        | __(class|globals|builtins|subclasses|mro|import)__
        """,
    ),
    ("jndi", r"\$\{\s*+(jndi|lower|upper|env|sys|::-)"),
    (
        "file inclusion",
        r"""
        \.\./ | \.\.\\
        | /etc/(passwd|shadow|hosts) | /proc/self/ | win\.ini | boot\.ini
        | c:\\windows
        | \b(file|gopher|dict|php|expect|phar|jar|ldap)://
        | 169\.254\.169\.254 | metadata\.google\.internal
        """,
    ),
    (
        # Out-of-band callback domains, used to confirm blind injection.
        "callback",
        r"""
        burpcollaborator\.net | oastify\.com | \binteract\.sh
        | \boast\.(pro|live|site|online|fun|me)\b | dnslog\.cn | \bxss\.ht\b
        | canarytokens\.com
        """,
    ),
]
PAYLOADS = [
    (reason, re.compile(pattern, re.IGNORECASE | re.VERBOSE))
    for reason, pattern in PAYLOADS
]

# Characters of a single value (the path, the query string, a header, a form
# field) which are inspected.
MAX_INSPECTED = 8192

# Payloads which may turn up in *any* header: Log4Shell and Shellshock were
# sprayed into all of them, and callbacks are planted in Host-like headers.
HEADER_PAYLOADS = {"jndi", "callback"}
SHELLSHOCK = re.compile(r"\(\)\s*\{")

SCANNER_USER_AGENTS = re.compile(
    r"sqlmap|nikto|nuclei|wpscan|acunetix|nessus|openvas|zgrab|masscan|dirbuster"
    r"|gobuster|feroxbuster|ffuf|wfuzz|w3af|arachni|netsparker|joomscan"
    r"|commix|xsstrike|dalfox|jaeles|whatweb|burp|zap/|owasp",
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
    "TRIPWIRE_PAYLOAD_EXEMPT": r"^/admin/",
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


def _decoded(value):
    """``value`` URL-decoded once and twice, to see through double encoding."""
    once = unquote_plus(value)
    return (once, unquote_plus(once)) if "%" in once else (once,)


def payload(value):
    """Which kind of attack payload ``value`` contains, or ``None``.

    Only the first ``MAX_INSPECTED`` characters are looked at: the patterns
    are written to run in linear time, but every request pays for them.
    """
    if not value:
        return None
    value = value[:MAX_INSPECTED]
    if "\x00" in value:
        return "nul byte"
    for decoded in _decoded(value):
        if "\x00" in decoded:
            return "nul byte"
        for reason, pattern in PAYLOADS:
            if pattern.search(decoded):
                return reason
    return None


def default_signature(request):
    """What gives the request away as a probe, or ``None``.

    NUL bytes are null-byte injection (``/%00.env``, ``shell.php%00.jpg``):
    nothing legitimate puts one into a URL or a header, and Django's form
    fields reject them anyway.
    """
    if "\x00" in request.path:
        return "nul byte"
    if PROBED_PATHS.search(request.path):
        return "probed path"
    if SCANNER_USER_AGENTS.search(request.headers.get("User-Agent", "")):
        return "scanner"

    # Editors legitimately put markup into the admin, and into its URLs.
    pattern = setting("TRIPWIRE_PAYLOAD_EXEMPT")
    exempt = bool(pattern and re.search(pattern, request.path))

    for name, value in request.headers.items():
        if "\x00" in value:
            return "nul byte"
        if SHELLSHOCK.search(value):
            return "shellshock"
        if (reason := payload(value)) and (
            reason in HEADER_PAYLOADS
            or (not exempt and name in {"Referer", "User-Agent"})
        ):
            return reason

    if exempt:
        return None
    return payload(request.path) or payload(request.META.get("QUERY_STRING", ""))


def signature(request):
    return _callable("TRIPWIRE_SIGNATURE", default_signature)(request)


def strike_request(request, reason):
    """Count a strike against the client of ``request``, for code outside
    the middleware (``django_tripwire.forms.check_form``). Returns whether
    the client is banned now.
    """
    if not setting("TRIPWIRE_ENABLED"):
        return False
    try:
        address = client_ip(request)
        network = client_network(address)
    except (KeyError, ValueError):
        return False
    if is_allowlisted(address):
        return False
    return strike(network, request, reason)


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
