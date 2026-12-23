from django.db import migrations, models
from django.db.migrations.exceptions import IrreversibleError


def add_resource_plural(apps, schema_editor):
    schema_editor.execute(
        'ALTER TABLE api_addoninstance '
        'ADD COLUMN IF NOT EXISTS resource_plural varchar(253) NULL')


def reverse_resource_plural(apps, schema_editor):
    raise IrreversibleError(
        'Addon resource identity is expand-only; application rollback retains the column')


def backfill_resource_plurals(apps, schema_editor):
    AddonInstance = apps.get_model('api', 'AddonInstance')
    database = schema_editor.connection.alias
    instances = AddonInstance.objects.using(database).filter(
        resource_plural__isnull=True).iterator()
    for instance in instances:
        instance.resource_plural = instance.kind.lower()
        instance.save(update_fields=['resource_plural'], using=database)


class Migration(migrations.Migration):

    dependencies = [
        ('api', '0036_usageoutbox'),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.RunPython(
                    add_resource_plural,
                    reverse_resource_plural,
                ),
            ],
            state_operations=[
                migrations.AddField(
                    model_name='addoninstance',
                    name='resource_plural',
                    field=models.CharField(
                        editable=False, max_length=253, null=True),
                ),
            ],
        ),
        migrations.RunPython(
            backfill_resource_plurals, migrations.RunPython.noop),
    ]
