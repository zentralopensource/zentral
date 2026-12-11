from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("turbo", "0004_jobupload_last_swept_at"),
    ]

    operations = [
        migrations.AlterField(
            model_name="job",
            name="kind",
            field=models.CharField(
                choices=[
                    ("script", "Script"),
                    ("mscp_check", "mSCP check"),
                    ("sysdiagnose", "Sysdiagnose"),
                    ("file_export", "File export"),
                    ("os_log", "OS log"),
                ],
                editable=False,
                max_length=32,
            ),
        ),
        migrations.AlterField(
            model_name="command",
            name="backend",
            field=models.CharField(
                choices=[("sysdiagnose", "Sysdiagnose"), ("file_export", "File export"), ("os_log", "OS log")]
            ),
        ),
        migrations.CreateModel(
            name="OSLog",
            fields=[],
            options={
                "verbose_name": "OS log",
                "proxy": True,
                "indexes": [],
                "constraints": [],
            },
            bases=("turbo.command",),
        ),
    ]
