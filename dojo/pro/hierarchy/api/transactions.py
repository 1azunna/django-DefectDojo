"""
The transaction an OSS API write of an asset runs in (one ``Pro:`` line in the API v2 viewset and in each API v3
asset write), so that an Organization move is locked, checked, saved and cleaned up as one unit (see ``signals``).
Refusals become the API's own 4xx: a permission refusal stays PermissionDenied (403 in both APIs); a rule error is a
validation error on the Organization field (400).
"""
from contextlib import contextmanager

from django.core.exceptions import PermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from rest_framework.exceptions import ValidationError as RestValidationError

from dojo.pro.hierarchy import services


@contextmanager
def organization_write(*, field="prod_type", rest_framework=False):
    try:
        with transaction.atomic():
            yield
    except services.HierarchyPermissionError as error:
        raise PermissionDenied(str(error.detail)) from None
    except services.HierarchyError as error:
        if rest_framework:
            raise RestValidationError({field: [str(error.detail)]}) from None
        raise DjangoValidationError({field: [str(error.detail)]}) from None
