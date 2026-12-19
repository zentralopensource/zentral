from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('realms', '0017_scim_provisioning_policies'),
    ]

    operations = [
        migrations.AddField(
            model_name='realmuser',
            name='deleted_at',
            field=models.DateTimeField(null=True),
        ),
        migrations.AlterUniqueTogether(
            name='realmuser',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='realmuser',
            constraint=models.UniqueConstraint(condition=models.Q(('deleted_at__isnull', True)),
                                               fields=('realm', 'username'),
                                               name='realms_realmuser_realm_username_not_deleted'),
        ),
        migrations.AddConstraint(
            model_name='realmuser',
            constraint=models.UniqueConstraint(condition=models.Q(('deleted_at__isnull', True)),
                                               fields=('realm', 'scim_external_id'),
                                               name='realms_realmuser_realm_scim_external_id_not_deleted'),
        ),
    ]
