# Agent notes

- Commit feature by feature (one commit per logical change), without
  attribution lines (no Co-Authored-By, no "Generated with").
- Run the tests with ``tox`` or ``.venv/bin/python tests/manage.py test testapp``.
- Every signature must be something a legitimate visitor can't send by
  accident: a ban locks out everybody sharing the address. Add a test to
  ``test_ordinary_requests_are_not`` for anything a new signature might catch.
