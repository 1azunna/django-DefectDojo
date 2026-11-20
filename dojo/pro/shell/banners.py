"""
Shell banners: a Pro app registers a provider, and base.html shows each banner it returns above the page, with the
announcement banners. A provider takes the request and returns None or ``{"source", "style", "message"}``; the
message is plain text. Providers are registered from ``ready()``, so an app that is off registers none.
"""
import logging

logger = logging.getLogger(__name__)

_PROVIDERS = []


def register(provider):
    if provider not in _PROVIDERS:
        _PROVIDERS.append(provider)


def unregister(provider):
    if provider in _PROVIDERS:
        _PROVIDERS.remove(provider)


def collect(request):
    banners = []
    for provider in _PROVIDERS:
        try:
            banner = provider(request)
        except Exception:
            logger.exception("shell: banner provider %s failed", getattr(provider, "__qualname__", provider))
            continue
        if banner:
            banners.append(banner)
    return banners
