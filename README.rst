======================================================================
django-tripwire - Ban clients which probe the site for vulnerabilities
======================================================================

.. image:: https://github.com/feincms/django-tripwire/workflows/Tests/badge.svg
    :target: https://github.com/feincms/django-tripwire/
    :alt: CI Status

Vulnerability scanners send requests nobody else sends: ``/wp-login.php`` on
a Django site, ``/.env``, ``/.git/config``, ``../../etc/passwd``,
``?id=1' UNION SELECT ...``, NUL bytes, a ``sqlmap`` user agent. Each of them
is a strike against the client's address. Three strikes within ten minutes
ban the address for an hour: every request then gets a 403 saying so.

The point is being noticed. A scanner -- or a penetration tester -- sees
right away that somebody is watching, and you get a log entry (an error, so
Sentry and friends report it) for every ban.

The signatures are deliberately limited to things a visitor can't send by
accident. One company's or school's visitors often share a single address,
and a false positive would lock all of them out.


Installation
============

- ``pip install django-tripwire``
- Add ``"django_tripwire"`` to ``INSTALLED_APPS`` (for the management
  command).
- Add ``"django_tripwire.middleware.tripwire_middleware"`` to ``MIDDLEWARE``,
  near the top: a banned client should get nothing else out of the site.

Strikes and bans live in the cache, so use a cache all your processes share
(Redis, Memcached, the database cache) -- with the local memory cache, every
process counts and bans on its own.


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
    Duration of a ban in seconds, defaults to ``3600``.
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
``TRIPWIRE_BANNED_VIEW``
    A callable (or its dotted path) returning the response for a banned
    client. Defaults to a plain text 403.


Lifting a ban
=============

``./manage.py tripwire_unban 198.51.100.7`` (or ``django_tripwire.core.unban()``).


Signals
=======

``django_tripwire.signals.client_banned`` is sent with ``network``,
``reason`` and ``request`` whenever a client is banned.
