import uuid

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('api', '0035_app_archived'),
    ]

    operations = [
        migrations.CreateModel(
            name='UsageOutbox',
            fields=[
                ('uuid', models.UUIDField(
                    auto_created=True, default=uuid.uuid4, editable=False,
                    primary_key=True, serialize=False, unique=True, verbose_name='UUID')),
                ('created', models.DateTimeField(auto_now_add=True)),
                ('updated', models.DateTimeField(auto_now=True)),
                ('identifier', models.CharField(max_length=64, unique=True)),
                ('status', models.CharField(
                    choices=[('pending', 'Pending'), ('delivered', 'Delivered'),
                             ('failed', 'Failed')],
                    default='pending', max_length=9)),
                ('attempts', models.PositiveIntegerField(default=0)),
                ('available_at', models.DateTimeField(db_index=True)),
                ('delivered_at', models.DateTimeField(
                    blank=True, db_index=True, null=True)),
                ('last_error', models.TextField(blank=True, default='')),
                ('payload', models.JSONField()),
            ],
            options={
                'indexes': [models.Index(
                    fields=['status', 'available_at'], name='usage_outbox_due_idx')],
            },
        ),
    ]
