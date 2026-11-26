from zentral.conf.extra_links import get_user_extra_links


def extra_links(request):
    """Django context processor to add the extra links from base.json"""
    if not request.user.is_authenticated:
        return {}
    return {'zentral_extra_links': get_user_extra_links(request.user)}
