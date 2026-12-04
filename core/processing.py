"""Cooperative cancellation shared by capture analysis functions."""


class CaptureCancelled(Exception):
    """The user cancelled the current analysis."""


def check_cancellation(cancel_requested):
    if cancel_requested is not None and cancel_requested():
        raise CaptureCancelled()
