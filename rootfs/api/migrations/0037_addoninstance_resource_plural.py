from django.db import migrations, models


def backfill_resource_plurals(apps, schema_editor):
    AddonInstance = apps.get_model('api', 'AddonInstance')
    database = schema_editor.connection.alias
    instances = AddonInstance.objects.using(database).all().iterator()
    for instance in instances:
        instance.resource_plural = instance.kind.lower()
        instance.save(update_fields=['resource_plural'], using=database)


class Migration(migrations.Migration):

    dependencies = [
        ('api', '0036_usageoutbox'),
    ]

    operations = [
        migrations.AddField(
            model_name='addoninstance',
            name='resource_plural',
            field=models.CharField(
                editable=False, max_length=253, null=True),
        ),
        migrations.RunPython(
            backfill_resource_plurals, migrations.RunPython.noop),
        migrations.AlterField(
            model_name='addoninstance',
            name='resource_plural',
            field=models.CharField(editable=False, max_length=253),
        ),
    ]
