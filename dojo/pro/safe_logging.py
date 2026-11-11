"""
Logging a caught exception without its text.

An exception's message can carry the data being written: PostgreSQL's "Failing row contains (...)" lists the whole
row, with usernames, addresses and user agents. Paths that swallow a database write failure (the login attempt
ledger, Diagnostics' record_event) log it with ``log_error``: the message, the exception's type and its stack frames
(file, line, code), never ``str(exception)`` or local values.
"""
import sys
import traceback


def log_error(logger, message, *args):
    """Log ``message % args`` at ERROR with the current exception's type and stack frames, never its text."""
    error = sys.exc_info()[1]
    logger.error(message + ": %s\n%s", *args, type(error).__name__,
                 "".join(traceback.format_tb(error.__traceback__)) if error is not None else "")
