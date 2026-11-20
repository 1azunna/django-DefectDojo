"""Shell signal receivers, connected in ``ShellConfig.ready``."""
import logging

from dojo.pro.shell import defaults

logger = logging.getLogger(__name__)


def mark_landing_after_login(sender, request=None, user=None, **kwargs):
    """Default Landing Page (P5 5.2): the next visit to Home may forward to the landing page. Never blocks a login."""
    if request is None:
        return
    try:
        defaults.mark_after_login(request)
    except Exception:
        logger.exception("shell: could not record the post-login landing")
