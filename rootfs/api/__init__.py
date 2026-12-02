"""
The **api** Django app presents a RESTful web API for interacting with the **drycc** system.
"""
import drycc
from .settings.celery import app as celery_app

__version__ = drycc.__version__
__all__ = ('celery_app',)
