Change log
==========

Next version
~~~~~~~~~~~~

0.2 (2026-12-11)
~~~~~~~~~~~~~~~~

- **Security:** Fixed catastrophic backtracking in the SQL injection pattern
  of 0.1. A query string of ``union`` followed by many ``/**/`` comments took
  seconds or longer to check, on every request -- a denial of service for
  anybody running 0.1. All quantifiers in the payload patterns are possessive
  now, only the first 8192 characters of a value are inspected, and the tests
  time every pattern on hostile input.
- Dropped Python 3.10, possessive quantifiers need 3.11.
- Detect many more attack payloads: XSS, SQL, command and template injection,
  path traversal and file inclusion, Log4Shell, and the callback domains of
  Burp Collaborator and interactsh, also when double URL-encoded. They are
  checked in the path, the query string, ``Referer`` and ``User-Agent``;
  Log4Shell, Shellshock and callback domains in any header. More scanner
  user agents and probed paths (``WEB-INF``, ``.vscode``, Tomcat's manager
  and others) too.
- Added ``TRIPWIRE_PAYLOAD_EXEMPT`` (defaults to ``r"^/admin/"``): paths
  where payloads in the URL are not strikes, because editors legitimately
  put markup there.
- Added ``django_tripwire.forms.check_form()`` and ``check_data()``, which
  count attack payloads in submitted form data as strikes. The middleware
  still doesn't read request bodies.
- Added ``django_tripwire.core.strike_request()`` for counting strikes from
  your own code.
- Banned clients get *418 I'm a teapot* with an ASCII teapot instead of a
  403.
- Bans last five minutes by default instead of an hour
  (``TRIPWIRE_BAN = 300``). Set ``TRIPWIRE_BAN = 3600`` to keep the old
  duration.
- The middleware raises ``ImproperlyConfigured`` unless ``django_tripwire``
  is in ``INSTALLED_APPS``, which provides the ``tripwire_unban`` command.
- ``manage.py check --deploy`` warns when the cache isn't shared between
  processes (``django_tripwire.W002``) or is the dummy cache
  (``django_tripwire.W001``).
- The reasons logged and sent with ``client_banned`` changed: ``"path"``,
  ``"query"`` and ``"user agent"`` became ``"probed path"``, the kind of
  payload (``"xss"``, ``"sql injection"``, ...) and ``"scanner"``.


0.1 (2026-12-11)
~~~~~~~~~~~~~~~~

- Initial release.
