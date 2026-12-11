======================================================================
django-tripwire - Ban clients which probe the site for vulnerabilities
======================================================================

.. image:: https://github.com/feincms/django-tripwire/workflows/Tests/badge.svg
    :target: https://github.com/feincms/django-tripwire/
    :alt: CI Status

Vulnerability scanners send requests nobody else sends, and each of them is
a strike against the client's address:

- paths which only exist on other software or leak files: ``/wp-login.php``
  on a Django site, ``/.env``, ``/.git/config``, ``/WEB-INF/web.xml``
- attack payloads in the path, the query string, the ``Referer`` or the
  ``User-Agent``: XSS, SQL injection, command and template injection, path
  traversal and file inclusion, Log4Shell, and the callback domains of Burp
  Collaborator and interactsh -- also double URL-encoded
- Log4Shell, Shellshock and callback domains in *any* header
- NUL bytes anywhere in the URL or the headers (``/%00.env``)
- the user agents of scanners: sqlmap, nikto, nuclei, ffuf and friends

Three strikes within ten minutes ban the address for five minutes: every request
then gets a *418 I'm a teapot*, with an ASCII teapot and a sentence saying
why. Unmistakable, and nobody takes it for a real permission problem.

The point is being noticed. A scanner -- or a penetration tester -- sees
right away that somebody is watching, and you get a log entry (an error, so
Sentry and friends report it) for every ban.

The signatures are deliberately limited to things a visitor can't send by
accident. One company's or school's visitors often share a single address,
and a false positive would lock all of them out. The tests hold a list of
ordinary search terms and contact form messages none of them may match.

The patterns run on whatever a client sends, so they are written to run in
linear time (the tests time them on hostile input), and only the first 8192
characters of a value are inspected.


Installation
============

- ``pip install django-tripwire``
- Add ``"django_tripwire"`` to ``INSTALLED_APPS``, for the management
  command and the deploy checks. The middleware refuses to load without it.
- Add ``"django_tripwire.middleware.tripwire_middleware"`` to ``MIDDLEWARE``,
  near the top: a banned client should get nothing else out of the site.

Strikes and bans live in the cache, so use a cache all your processes share
(Redis, Memcached, the database cache) -- with the local memory cache, every
process counts and bans on its own. ``manage.py check --deploy`` warns about
that (``django_tripwire.W002``) and about the dummy cache, with which nobody
is ever banned (``W001``).


Forms
=====

The middleware doesn't read request bodies. Check the forms the public fills
in yourself:

.. code-block:: python

    from django_tripwire.forms import check_form

    def contact(request):
        form = ContactForm(request.POST or None)
        if request.method == "POST":
            check_form(request, form)
            if form.is_valid():
                ...

A payload in any field is a strike. The submission goes on as usual; a
resulting ban takes effect with the client's next request. ``exclude=``
skips fields which legitimately take markup, and ``check_data(request,
data)`` works on any dict or ``QueryDict``. Don't use them on forms where
editors enter HTML or embed codes.


Behind a proxy
==============

By default the client is ``REMOTE_ADDR``, which behind a reverse proxy is the
proxy itself: the first scanner would ban everybody. Point
``TRIPWIRE_CLIENT_IP`` at a function returning the real address:

.. code-block:: python

    def client_ip(request):
        # Proxies append to X-Forwarded-For, so the leftmost entry is
        # whatever the client sent. Take the one your proxy added.
        return request.headers["X-Forwarded-For"].split(",")[-1].strip()

    TRIPWIRE_CLIENT_IP = "app.utils.client_ip"

If you already use django-ratelimit, the function behind
``RATELIMIT_IP_META_KEY`` is the right one.


Settings
========

``TRIPWIRE_ENABLED``
    Defaults to ``True``.
``TRIPWIRE_STRIKES``
    Strikes until a ban, defaults to ``3``.
``TRIPWIRE_WINDOW``
    Seconds in which the strikes have to happen, defaults to ``600``.
``TRIPWIRE_BAN``
    Duration of a ban in seconds, defaults to ``300``. Long enough to stop a
    scan in its tracks, short enough that a false positive on an address many
    visitors share costs little.
``TRIPWIRE_ALLOWLIST``
    Addresses or networks which are never banned, e.g.
    ``["198.51.100.0/24"]``. Defaults to ``[]``.
``TRIPWIRE_CLIENT_IP``
    A callable (or its dotted path) returning the client's address for a
    request. Defaults to ``REMOTE_ADDR``.
``TRIPWIRE_IPV6_PREFIX``
    IPv6 clients usually have a whole network to choose addresses from, so
    an IPv6 address counts as its network. Defaults to ``64``.
``TRIPWIRE_CACHE``
    The cache alias, defaults to ``"default"``.
``TRIPWIRE_SIGNATURE``
    A callable (or its dotted path) returning why a request is a probe (a
    short string), or ``None``. Defaults to
    ``django_tripwire.core.default_signature``; wrap it to add your own.
``TRIPWIRE_PAYLOAD_EXEMPT``
    A regular expression; paths matching it are not checked for payloads
    (but still for probed paths, NUL bytes and header attacks). Defaults to
    ``r"^/admin/"``, where editors legitimately put markup into URLs.
``TRIPWIRE_BANNED_VIEW``
    A callable (or its dotted path) returning the response for a banned
    client. Defaults to the plain text 418 described above.


Lifting a ban
=============

``./manage.py tripwire_unban 198.51.100.7`` (or ``django_tripwire.core.unban()``).


Signals
=======

``django_tripwire.signals.client_banned`` is sent with ``network``,
``reason`` and ``request`` whenever a client is banned.
