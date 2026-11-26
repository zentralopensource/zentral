import re
from collections.abc import Sequence
from urllib.parse import urlsplit

from zentral.conf import settings


# nginx decodes and normalizes a path to find its location: only the paths that it does not change are accepted
PROXIED_PATH_RE = re.compile(r"(?:/[A-Za-z0-9_-]+)+/?")


def _first_path_elem(path):
    if not isinstance(path, str) or not PROXIED_PATH_RE.fullmatch(path):
        return
    return path.split("/")[1]


def _split_link_url(link):
    url = link.get("url")
    if not url or not isinstance(url, str):
        return
    try:
        return urlsplit(url)
    except ValueError:
        return


def _is_absolute_link(link):
    split_url = _split_link_url(link)
    return bool(split_url and (split_url.scheme or split_url.netloc))


def _link_first_path_elem(link):
    split_url = _split_link_url(link)
    if not split_url or split_url.scheme or split_url.netloc:
        return
    return _first_path_elem(split_url.path)


def _get_proxied_extra_links(first_path_elem):
    return [link for link in settings.get("extra_links", []) if _link_first_path_elem(link) == first_path_elem]


def get_path_extra_links(path):
    first_path_elem = _first_path_elem(path)
    if not first_path_elem:
        return []
    return _get_proxied_extra_links(first_path_elem)


def _get_authorized_groups(link):
    authorized_groups = link.get("authorized_groups")
    # a string is a sequence too, and would match its characters
    if isinstance(authorized_groups, str) or not isinstance(authorized_groups, Sequence):
        return []
    return authorized_groups


def is_user_authorized_for_extra_links(user, extra_links):
    if not extra_links:
        return False
    if user.is_superuser:
        return True
    group_names = user.group_name_set
    return all(group_names.intersection(_get_authorized_groups(link)) for link in extra_links)


def get_user_extra_links(user):
    user_extra_links = []
    for link in settings.get("extra_links", []):
        first_path_elem = _link_first_path_elem(link)
        if first_path_elem:
            # nginx only sends the prefix of the location: a proxied link opens with the groups
            # of all the links that share its first path element, and is shown only if it opens
            scope = _get_proxied_extra_links(first_path_elem)
        elif _is_absolute_link(link):
            scope = [link]
        else:
            # no URL, or a relative URL that nginx would change: the link never opens
            continue
        if is_user_authorized_for_extra_links(user, scope):
            user_extra_links.append(link)
    return user_extra_links
