from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


def link_realm_users(apps, schema_editor):
    # the rule of RealmUser.get_users, without the events: a realm user with several matches stays without a link
    User = apps.get_model("accounts", "User")
    RealmUser = apps.get_model("realms", "RealmUser")
    user_pks = {"email": {}, "username": {}}
    for pk, email, username in User.objects.filter(is_service_account=False).values_list("pk", "email", "username"):
        if email:
            user_pks["email"][email] = pk
        if username:
            user_pks["username"][username] = pk
    realm_users = []
    for realm_user in (RealmUser.objects.filter(realm__enabled_for_login=True, user__isnull=True)
                                        .only("pk", "email", "username")):
        matching_user_pks = {user_pks[attr][val]
                             for attr, val in (("email", realm_user.email), ("username", realm_user.username))
                             if val and val in user_pks[attr]}
        if len(matching_user_pks) == 1:
            realm_user.user_id = matching_user_pks.pop()
            realm_users.append(realm_user)
    RealmUser.objects.bulk_update(realm_users, ["user"], batch_size=1000)


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ('accounts', '0026_superusers_have_no_api_token'),
        ('realms', '0018_realmuser_deleted_at'),
    ]

    operations = [
        migrations.AddField(
            model_name='realmuser',
            name='user',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                                    to=settings.AUTH_USER_MODEL),
        ),
        migrations.RunPython(link_realm_users, migrations.RunPython.noop),
    ]
