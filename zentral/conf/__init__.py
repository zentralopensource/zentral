import base64
import gzip
import json
import logging
import os
from urllib.parse import urlparse
import yaml
from zentral.core.exceptions import ImproperlyConfigured
from .config import ConfigDict, ResolverMethodProxy


__all__ = ['api_base_url', 'get_retention_days', 'settings', 'user_templates_dir']


logger = logging.getLogger("zentral.conf")


#
# Zentral settings
#
# JSON or YAML
# loaded from the ZENTRAL_CONF env variable or
# from the base.(json|ya?ml) file in the ZENTRAL_CONF_DIR.
#


ZENTRAL_CONF_ENV_VARS = ("B64GZIP_ZENTRAL_CONF", "ZENTRAL_CONF")
ZENTRAL_CONF_DIR_ENV_VAR = "ZENTRAL_CONF_DIR"


def get_conf_dir():
    conf_dir = os.environ.get(ZENTRAL_CONF_DIR_ENV_VAR)
    if not conf_dir:
        conf_dir = os.path.realpath(os.path.join(os.path.dirname(__file__),
                                    "../../conf"))
    if os.path.exists(conf_dir):
        return conf_dir
    else:
        logger.info("Could not find configuration directory")


def get_raw_configuration():
    # env
    for env_var in ZENTRAL_CONF_ENV_VARS:
        raw_cfg = os.environ.get(env_var)
        if raw_cfg:
            if env_var.startswith("B64GZIP"):
                try:
                    raw_cfg = gzip.decompress(base64.b64decode(raw_cfg))
                except Exception:
                    raise ImproperlyConfigured("Could not read base64gzipped zentral conf")
            logger.info("Got raw configuration from environment")
            return raw_cfg, "ENV"

    # file
    conf_dir = get_conf_dir()
    if conf_dir:
        for filename in ("base.json", "base.yaml", "base.yml"):
            filepath = os.path.join(conf_dir, filename)
            if os.path.exists(filepath):
                try:
                    with open(filepath, "r") as f:
                        raw_cfg = f.read()
                except Exception:
                    logger.exception("Could not read configuration file {}".format(filepath))
                else:
                    logger.info("Got raw configuration from file {}".format(filepath))
                    return raw_cfg, filepath

    raise ImproperlyConfigured("Could not get raw configuration")


def get_configuration():
    raw_cfg, src = get_raw_configuration()
    for loader, kwargs in ((json.loads, {}),
                           (yaml.load, {"Loader": yaml.SafeLoader})):
        try:
            return loader(raw_cfg, **kwargs)
        except (ValueError, yaml.YAMLError):
            pass
    raise ImproperlyConfigured("Could not parse raw configuration from {}".format(src))


class APIDict(ConfigDict):
    """Special ConfigDict class for the "api" section

    Get values from deprecated configuration keys.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # load deprecated tls_server_certs
        tls_server_certs = self.get("tls_server_certs")
        if tls_server_certs and "tls_fullchain" not in self:
            logger.warning("Loading tls_fullchain from deprecated tls_server_certs")
            self._collection["tls_fullchain"] = ResolverMethodProxy(self._resolver, "file", tls_server_certs)
        # load deprecated tls_server_key
        tls_server_key = self.get("tls_server_key")
        if tls_server_key and "tls_privkey" not in self:
            logger.warning("Loading tls_privkey from deprecated tls_server_key")
            self._collection["tls_privkey"] = ResolverMethodProxy(self._resolver, "file", tls_server_key)
        # if no fullchain but cert and chain, build fullchain
        cert = self.get("tls_cert")
        chain = self.get("tls_chain")
        if cert and chain and "tls_fullchain" not in self:
            logger.info("Build tls_fullchain from tls_cert & tls_chain")
            self._collection["tls_fullchain"] = "\n".join(c.strip() for c in (cert, chain))
        # if fqdn or fqdn_mtls build tls hostnames
        for src, dest in (("fqdn", "tls_hostname"),
                          ("fqdn_mtls", "tls_hostname_for_client_cert_auth")):
            value = self.get(src)
            if value:
                self._collection[dest] = "https://{}".format(value)
            else:
                deprecated_value = self.get(dest)
                if deprecated_value:
                    self._collection[src] = urlparse(deprecated_value).netloc
        # add webhook_fqdn
        if not self.get("webhook_fqdn"):
            self._collection["webhook_fqdn"] = self.get("fqdn")


class ZentralSettings(ConfigDict):
    custom_classes = {
        # use special config class for the api dict
        ("api",): APIDict
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # add default apps
        for app in ["accounts",
                    "realms",
                    "zentral.core.compliance_checks",
                    "zentral.core.events",
                    "zentral.core.incidents",
                    "zentral.core.probes",
                    "zentral.core.stores",
                    "zentral.core.terraform",
                    "zentral.core.zql",
                    "zentral.contrib.inventory"]:
            self.setdefault("apps", {}).setdefault(app, {})


settings = ZentralSettings(get_configuration())


#
# API base URLs
#
# api.fqdn and api.fqdn_mtls only hold the host, but a lot of the payloads, profiles and
# scripts we generate need the full base URL. Going through APIDict, which also accepts the
# deprecated api.tls_hostname* keys, would work too, but it makes the shape of the value
# impossible to guess from the call site: api.fqdn is a host, api.tls_hostname is a URL.
#


def api_base_url(for_client_cert_auth=False):
    fqdn = settings["api"]["fqdn_mtls" if for_client_cert_auth else "fqdn"]
    return f"https://{fqdn}"


#
# Retention days
#


def get_retention_days(app, key):
    default = 30
    try:
        value = settings["apps"][app][key]
    except KeyError:
        return default
    # int(True) is 1, so a boolean would give a retention of one day
    if not isinstance(value, bool):
        try:
            return max(1, int(value))
        except (TypeError, ValueError):
            pass
    logger.error("Wrong value set %s, default of %s used", key, default)
    return default


#
# App options
#


def app_option_enabled(app, key):
    # only a JSON true turns the option on: a string such as "false" is truthy
    try:
        value = settings["apps"][app][key]
    except KeyError:
        return False
    return value is True


#
# User templates
#
# The user can override the default templates by putting
# correctly named templates in the templates/ directory
# of the configuration directory
#


def get_user_templates_dir():
    conf_dir = get_conf_dir()
    if conf_dir:
        template_dir = os.path.join(conf_dir, "templates")
        if os.path.isdir(template_dir):
            return template_dir


user_templates_dir = get_user_templates_dir()
