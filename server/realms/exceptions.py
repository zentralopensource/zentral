class RealmUserError(Exception):
    def __init__(self, message, claims=None):
        super().__init__(message)
        self.claims = claims


class RealmLoginRefused(Exception):
    # the same message for each reason: the realm login does not tell that the account is a superuser,
    # or that another account matches
    message = "This Zentral account cannot log in with a realm. Log in with a password, or ask an administrator."

    def __init__(self, reason=None, realm_user=None, matching_users=None):
        super().__init__(self.message)
        self.reason = reason
        self.realm_user = realm_user
        # for a first link only: the accounts that match the realm user
        self.matching_users = matching_users
