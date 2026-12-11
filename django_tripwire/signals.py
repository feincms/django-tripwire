from django.dispatch import Signal


#: Sent when a client is banned, with ``network``, ``reason`` and ``request``.
client_banned = Signal()
