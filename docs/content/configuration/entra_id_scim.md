---
title: Entra ID - SCIM
weight: 135
---

This guide connects the provisioning service of [Entra ID](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups) to Zentral with SCIM. Entra ID creates, updates, deactivates and deletes the Realm Users. It creates, updates and deletes the Realm Groups, and sets their members. The synchronization is one-way, from Entra ID to Zentral.

## Update the Zentral realm

Configure an [Entra ID realm](entra_id_saml.md) with the `SCIM enabled` option. If you already have a realm, update it and enable SCIM. After you save the realm, the detail page of the realm shows the `SCIM root URL`. Entra ID sends its requests to this URL.

## Provision a Zentral service account

Entra ID authenticates with the API token of a Zentral service account. A superuser makes the service account, gives it a role for SCIM only, adds an API token to it, and writes the PBAC policy. The [Okta SCIM guide](okta_scim.md) gives these steps. They are the same for Entra ID. Keep the API token: you need it in the next step.

## Configure the provisioning

1. In Entra ID, open `Enterprise Applications`, and select the application of the realm.
2. Select `Provisioning`, then `New configuration`.
3. Set the `Tenant URL` to the `SCIM root URL` of the realm.
4. Set the `Secret Token` to the API token of the service account.
5. Click `Test Connection`. Entra ID looks for a user that does not exist, and Zentral answers with an empty list.
6. Save the configuration.

## Attribute mappings

Keep the default attribute mappings. Zentral uses these SCIM attributes:

| SCIM attribute | Realm User |
|---|---|
| `userName` | Username |
| `externalId` | SCIM external ID |
| `active` | SCIM active? |
| `displayName`, `name.formatted` | Full name. Zentral uses `displayName`, or `name.formatted` if the request has no `displayName`. |
| `name.givenName` | First name |
| `name.familyName` | Last name |
| `emails[type eq "work"].value` | Email |

Zentral ignores the other attributes, for example `title`, `phoneNumbers` or the attributes of the enterprise extension.

Entra ID finds the existing users and groups with their matching attribute. Zentral finds a user with `userName` or `externalId`, and a group with `displayName` or `externalId`. With another matching attribute, Zentral refuses the requests with a 400 error.

## Start the provisioning

1. Assign the users and the groups to the application. With the `Sync only assigned users and groups` scope, Entra ID provisions only the assigned users and groups.
2. To check the configuration, use `Provision on demand` with one user and one group. In Zentral, look at the Realm Users and at the Realm Groups of the realm.
3. Click `Start provisioning`.

Do not mix Realm Group mappings and SCIM. To give roles to the members of a Realm Group, use [Role mappings](sso.md).

## Deactivation and deletion

When you disable a user in Entra ID, or remove it from the application, Entra ID sets `active` to false. Zentral deactivates the Realm User. If the realm is enabled for login, Zentral also deactivates the Zentral user, with the rules of [SCIM and Zentral users](sso.md#scim-and-zentral-users).

When Entra ID deletes a user, Zentral marks the Realm User as deleted, with the rules of [Deleted users](sso.md#deleted-users).

## Audit events

Each request of Entra ID that changes a Realm User or a Realm Group emits `zentral_audit` events, with the rules of [SCIM audit events](sso.md#scim-audit-events). Entra ID sends a `PATCH` for each member of a Realm Group, and sends the same members again. Such a `PATCH` emits the events of the members that it adds or removes, and no event of the Realm Group. A `PATCH` that changes nothing emits no event.

## Request events

Each request of Entra ID also emits a `zentral_scim_request` event, with the rules of [SCIM request events](sso.md#scim-request-events). The event shows the operations of a `PATCH` without their values, the status of the response and the error. Compare these events with the provisioning logs of your Entra tenant: the logs show what Entra ID sent, and the events show what Zentral answered.
