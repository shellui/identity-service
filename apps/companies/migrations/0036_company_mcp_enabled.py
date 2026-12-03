from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('companies', '0035_sync_data_retention_days_state'),
    ]

    operations = [
        migrations.AddField(
            model_name='company',
            name='mcp_enabled',
            field=models.BooleanField(
                default=True,
                db_default=True,
                help_text=(
                    'When false, this company refuses MCP connections and the shell hides AI UI. '
                    'Enabled by default.'
                ),
            ),
        ),
    ]
