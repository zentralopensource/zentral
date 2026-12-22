from zentral.utils.apps import ZentralAppConfig


class ZentralZQLAppConfig(ZentralAppConfig):
    name = "zentral.core.zql"
    default = True
    verbose_name = "Zentral ZQL app"
