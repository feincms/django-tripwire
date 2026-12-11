from django_tripwire.core import payload, strike_request


def check_data(request, data, *, exclude=()):
    """Count a strike if submitted ``data`` (a ``QueryDict`` or a dict)
    carries an attack payload. Returns the reason, or ``None``.

    Only call it for forms the public fills in: an editor pasting embed code
    into the admin is not an attack.
    """
    getlist = getattr(data, "getlist", None)
    for key in data:
        if key in exclude or key == "csrfmiddlewaretoken":
            continue
        values = getlist(key) if getlist else [data[key]]
        for value in values:
            if isinstance(value, str) and (reason := payload(value)):
                strike_request(request, f"{reason} in form field {key}")
                return reason
    return None


def check_form(request, form, *, exclude=()):
    """``check_data()`` for a bound form's raw data -- not ``cleaned_data``,
    which has already lost what validation rejected (NUL bytes, say).

    ::

        form = ContactForm(request.POST)
        check_form(request, form)
        if form.is_valid():
            ...

    The submission itself goes on as usual; a resulting ban takes effect
    with the client's next request.
    """
    return check_data(request, form.data, exclude=exclude)
