from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('authapi', '0026_personal_access_token_app_id'),
    ]

    operations = [
        migrations.AddField(
            model_name='refreshtokensession',
            name='browser_session_key',
            field=models.CharField(blank=True, db_index=True, default='', max_length=40),
        ),
    ]
