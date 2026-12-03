from django.db import models

from .base import UuidAuditedModel


class UsageOutbox(UuidAuditedModel):
    """Store canonical Usage events until Dashboard acknowledges them.

    Pending rows include retryable failures. Failed rows require intervention.
    Pending and failed rows are never automatically deleted.
    """

    STATUS_CHOICES = (
        ('pending', 'Pending'),
        ('delivered', 'Delivered'),
        ('failed', 'Failed'),
    )

    identifier = models.CharField(max_length=64, unique=True)
    status = models.CharField(
        max_length=9, choices=STATUS_CHOICES, default=STATUS_CHOICES[0][0])
    attempts = models.PositiveIntegerField(default=0)
    available_at = models.DateTimeField(db_index=True)
    delivered_at = models.DateTimeField(null=True, blank=True, db_index=True)
    # Delivery code sanitizes and truncates error summaries to 2048 characters.
    last_error = models.TextField(blank=True, default='')
    payload = models.JSONField()

    class Meta:
        indexes = [
            models.Index(
                fields=['status', 'available_at'], name='usage_outbox_due_idx'),
        ]
