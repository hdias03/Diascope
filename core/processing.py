"""Cooperative cancellation shared by capture analysis functions."""


class CaptureCancelled(Exception):
    """The user cancelled the current analysis."""


# A lógica de análise não depende do Qt: recebe apenas uma função de consulta.
def check_cancellation(cancel_requested):
    if cancel_requested is not None and cancel_requested():
        raise CaptureCancelled()
