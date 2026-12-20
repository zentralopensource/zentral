---
title: SSO Setup
weight: 110
---

## Realms

### Overview

Realms are authentication configurations that connect Zentral with an identity provider (IdP), to allow users access to different services in Zentral. Zentral supports SAML, OIDC, and LDAP, to provide Single Sign-On (SSO). Zentral also supports the System for Cross-Domain Identity Management (SCIM). With SCIM, changes at the IdP are immediately pushed to Zentral. 

The Realm configuration enables SSO authentication for:

* the Zentral Web Console administration  
* the User Portal   
* enrollment with Mobile Device Management and Automated Device Enrollment (ADE), Over-the-Air Enrollment (OTA), and Account Driven Enrollments

### Realm Users & IdP Claims

Your IdP provides user information to authenticate and log in to Zentral with SSO. In Zentral, IdP user attributes are called "Claims". IdP Claims are mapped to Realm User attributes. The Claims differ with IdPs and the IdP Claim for username could be something like “email”, “name” or “username”. You can also define custom attributes (e.g. “department”). Please refer to **[SSO Setup Guides](#sso-setup-guides)** for detailed instructions.

### Realm Setup

Only a superuser logged in without a Realm can create or change a Realm.

A Realm can store a secret: the bind password of an LDAP Realm, or the client secret of an OpenID Connect Realm. Zentral uses the secret to connect to the IdP. The secret is not in the HTTP API, for any user. On the Realm page, only a superuser logged in without a Realm sees the secret. The other users see `set` when the Realm has a secret. To change a secret, update the Realm in the console. The update form shows the current secret, and keeps it if you do not change the field.

Each creation and each update of a Realm in the console emits a `zentral_audit` event. The event does not contain the secrets. Its `changed_secrets` attribute lists the keys of the secrets that the change sets, changes or removes, for example `bind_password`.

A superuser cannot log in with a Realm: through a Realm, the IdP would control the superuser account. A superuser logs in with a password. A Realm login that finds a superuser fails, and a Realm session stops when its user becomes a superuser. A user that a Realm login made has no password, so it cannot be a superuser.

It is good practice to separate users that will have access to the Zentral Web Console from users that will only “consume” the services (enrollment in MDM, the User Portal). You would end up with end-users that could log in to Zentral otherwise, whether or not they have permissions to change or view any settings. To do this, you can, and should, configure multiple Realms: One for Zentral Administration, one for MDM Enrollment and the User Portal.

#### SAML Realms 

1. To create a SAML Realm in Zentral Select Realms from the platform settings menu in the top right corner  
2. Click the \+ icon to create a new Realm, select the type, e.g. SAML Realm and set a name  
3. Give Access:  
1) For Zentral admins, check “Enable for login”, and set “Login session expiry” (e.g. 3600\)  
2) For the MDM Enrollment, leave “enable for login” unchecked. Optional: check “User Portal”, if active   
4. Map the Claims from your IdP to the Username, Email, First name, Last name fields and any custom attributes  
5. If using, enable SCIM  
6. Pull a meta-data file from our IdP and upload it to Zentral (please refer to **[SSO Setup Guides](#sso-setup-guides)** for detailed instructions)  
7. Click save. You should see an overview of the Realm   
8. Update the SAML config with the IdP: Copy the values for “Entity ID” and “Assertion Consumer Service URL” (ACL) over to your IdP  
   

Check that everything works: click the 'Test' button (icon to the right of the realm name) on the Zentral Realm detail page. It will trigger an authentication with the IdP and display the claims Zentral receives with their mappings.

### Linked Zentral account

On a Realm enabled for login, each Realm User has a link to one Zentral account. The login and SCIM use this link:

* When the Realm User has no link, Zentral looks for the accounts that have the email or the username of the Realm User. Zentral does not use an empty email or username, and does not use the service accounts. This is the first link.
* When the Realm User has a link, Zentral uses only the linked account. A change of the email or of the username, in the IdP or in Zentral, does not change the link.
* When you delete the linked account, Zentral removes the link. The next login or SCIM write of the Realm User makes a new first link.
* A deleted Realm User keeps its link.

More than one Realm User can link to the same account, for example one Realm User in each Realm.

A `zentral_audit` event of the Realm User shows each new link. In the audit events, a Realm User with a link has a `user` attribute, with the `pk` and the `username` of its account.

The upgrade to this version makes the first link of the Realm Users of the Realms enabled for login. This includes the deleted Realm Users. The upgrade links a Realm User only when one account matches, and emits no event.

#### Login

On the first link, the login:

* creates a remote account when no account matches, and links the Realm User to it,
* links the Realm User to the account when one account matches, and this account can log in,
* fails when more than one account matches,
* on a Realm with SCIM, fails when another Realm User of the same Realm links to the matching account. This includes the deleted Realm Users.

Without SCIM, Zentral identifies a Realm User by its username. When the IdP changes the username of a user, the next login makes a new Realm User. This Realm User can link to the account of the old Realm User.

When the Realm User has a link, the login uses only the linked account. If this account cannot log in, the login fails. The login does not try another account.

An account cannot log in with a Realm when it is not active, when it is a superuser, or when it is a service account. A login that fails does not make a link.

#### SCIM

Each SCIM write of a Realm User updates its linked account, with the rules of [SCIM and Zentral users](#scim-and-zentral-users). When an update of a Realm User makes the first link, Zentral looks for the email and the username before the update.

On the first link, SCIM does not use an account that another Realm User of the same Realm links to. This includes the deleted Realm Users. The login on a Realm with SCIM uses the same rule. Thus Zentral does not give the account of a deleted Realm User to a new Realm User.

When SCIM finds no account, it does not create one, and changes no account. When SCIM finds more than one account, or when other Realm Users of the Realm link to all the matching accounts, it does not make a link, and Zentral logs an error or a warning. In all these cases, the SCIM write succeeds.

SCIM can link a Realm User to a superuser. SCIM does not write on a superuser.

#### Failed logins

The login shows the same message for each failure. For each failure, Zentral emits one `zentral_failed_login` event. The event links to the Realm and to the Realm User. It has these attributes:

| Attribute | Value |
|---|---|
| `realm` | The `pk` and the `name` of the Realm. |
| `realm_user` | The Realm User, with the attributes of its audit events. This includes its `user` link, when it has one. |
| `reason` | `inactive`: the account is not active. `superuser`: the account is a superuser. `service_account`: the account is a service account. `several_accounts`: on the first link, more than one account matches. `other_realm_user`: on the first link, on a Realm with SCIM, another Realm User of the same Realm links to the matching account. |
| `matching_accounts` | Only on the first link: the accounts that match the Realm User. For each account: `pk`, `username`, `is_active`, and `linked_realm_users`, the other Realm Users of the same Realm that link to this account, with their `pk`, `username` and `deleted_at`. |

To get these failures, create a probe with the `zentral_failed_login` event type, and a payload filter on the `reason` attribute, with the `=` operator and the `inactive`, `several_accounts` and `other_realm_user` values.

#### Fix a first link

When the login fails on the first link, open the Realm User page. The page shows the matching Zentral users. For each user, it shows the other Realm Users of the Realm that link to this user, and the date of their deletion. Then do one of these fixes:

* If the matching account is not the account of this person, delete the account. The next login can then create a new remote account.
* If the matching account is the account of this person, click **Link to this account**. On a Realm with SCIM, Zentral then writes the SCIM state of the Realm User on the account, with the rules of [SCIM and Zentral users](#scim-and-zentral-users).

Only a superuser logged in without a Realm sees **Link to this account**. The action is only on a Realm User that has no link and that is not deleted. It links only to a matching account, and does not remove the links of the other Realm Users. It emits a `zentral_audit` event for the Realm User.

#### What the link does not cover

* The link does not limit the trust between Realms. A Realm User can link to an account that a Realm User of another Realm links to. Enable for login only the Realms that you trust.
* The upgrade does not link a Realm User that matches more than one account. Use **Link to this account** for these Realm Users, before the IdP deletes them.
* On a Realm without SCIM, Zentral does not know when a person leaves. Deactivate or delete the account in Zentral.
* Do not give the user of a person to another person in the IdP. Zentral identifies a Realm User by its username, or with SCIM by its external ID. It cannot see this change, and it uses the same Realm User and the same account.

## Realm Groups

Realm Groups organize users into groups for managing access and permissions. There are two methods to achieve this:

1. User Claims → Realm Group mappings:  
   You can map IdP claims to Realm Groups in Zentral. For example, you could include your IdP group memberships in the Claims, and let Zentral look for a Value to map users that match the criteria to a Realm Group. Claims (and therefore Realm Group memberships) are updated when the user logs in:   
- If the IdP Claim matches, the user is added to the Realm Group.  
- If the IdP Claim does not match, the user is removed from the Realm Group.

2. SCIM:  
   Automates the synchronization of user attributes and group memberships from the IdP. Preferred method when available, because changes are pushed from the IdP. **Currently the SCIM functionality is only fully tested with Okta**.

Note: Do not mix Realm Group mappings and SCIM. Use one method based on your IdP's capabilities.

### SCIM and Zentral users

When the Realm is enabled for login, SCIM also updates the Zentral user of the Realm User: see [Linked Zentral account](#linked-zentral-account). What SCIM writes depends on the Zentral user:

| Zentral user | Username and email | First name and last name | Deactivate | Activate again |
|---|---|---|---|---|
| Remote user | Yes | Yes | Yes | Yes |
| Local user | No | Yes | Yes | No |
| Superuser | No | No | No | No |

* If another Zentral user has the new username or email of a remote user, SCIM refuses the write with a 409 error. If the write also deactivates the remote user, SCIM deactivates it and keeps the old username or email, on the Zentral user and on the Realm User.
* SCIM does not write an empty username or email on a remote user.
* The username and the email of a local user are credentials, and an activation would make the password of the user work again. Only an operator can activate a local user again.
* A deactivated user cannot log in, and loses all access immediately.

To offboard a superuser:

1. If the user is the last superuser, make a new superuser.
2. As another superuser, remove the superuser flag of the user.
3. Delete the user. The IdP does not send the deactivation again after you remove the flag, so do not wait for SCIM.

If you can view the Realm Users, these pages show their SCIM status:

| Page | What it shows |
|---|---|
| Users list | For each user, the Realm Users that link to it, with "SCIM inactive" next to a Realm User that SCIM deactivated, and "deleted" next to a Realm User that the IdP deleted. Use it to find a superuser that the IdP deactivated or deleted. |
| User page | The same Realm Users, with "SCIM active?" and "Last SCIM update". |
| Realm User page | "SCIM active?" and "Last SCIM update", "Deleted" if the IdP deleted the Realm User, and its Zentral user. When the Realm User has no link, the matching Zentral users: see [Fix a first link](#fix-a-first-link). |

"Last SCIM update" is "-" if SCIM never wrote the Realm User. The IdP does not always send a user again when nothing changes, so an old time does not always mean that SCIM stopped.

### Deleted users

When the IdP deletes a user with SCIM, Zentral:

* deactivates the Zentral user, with the rules above,
* removes the Realm User from its Realm Groups. The devices that the Realm User enrolled lose the tags of these Realm Groups, and get no Realm Group tags from it later,
* removes the Realm User from the SCIM API.

Zentral keeps the Realm User, because the login sessions, the MDM enrollments and the Santa ballots refer to it. Zentral never uses a deleted Realm User again. If the IdP creates a user with the same username or the same external ID later, Zentral creates a new Realm User, because it can be another person. Until then, a login with this username fails on the Realm.

The deleted Realm User keeps the link to its Zentral account. SCIM does not link a new Realm User to this account: see [Linked Zentral account](#linked-zentral-account).

### SCIM audit events

Each SCIM write emits `zentral_audit` events. The request of each event shows the service account of the IdP.

| SCIM write | Events |
|---|---|
| Creation of a Realm User | `created` for the Realm User. |
| Update of a Realm User | `updated` for the Realm User. |
| Deletion of a Realm User | `updated` for the Realm User, because Zentral keeps it. The event shows `deleted_at` and `scim_active`. `deleted` for each Realm Group membership of the Realm User. |
| Creation or update of a Realm Group | `created` or `updated` for the Realm Group. `created` or `deleted` for each Realm Group membership that the write adds or removes. `updated` for each child group that the write adds or removes: the event shows its `parent`. |
| Deletion of a Realm Group | `updated` for each child group, because it loses its parent. `deleted` for each Realm Group membership. `deleted` for the Realm Group. |
| Change of a Zentral user | `updated` for the Zentral user. The event shows `is_active`, so you can find the deactivations. |

* A write that changes many members emits one event for each member.
* An update emits an event also when it changes no attribute: SCIM saves the Realm User or the Realm Group each time. The exception is a `PATCH` of a Realm Group: see the next item.
* A `PATCH` of a Realm Group emits an `updated` event for the Realm Group only when it changes the display name or the external ID, or when it puts a console group under SCIM. A `PATCH` that changes only the members emits only the events of the members. A `PATCH` that changes nothing emits no event. Entra ID sends a `PATCH` for each member, and sends the same members again: without this rule, each of these requests would emit an identical event of the Realm Group.
* Apart from this, a `PATCH` emits the same events as a `PUT` that makes the same change.
* The IdP can delete a Realm Group without removing its members first. Zentral emits the events of the members and of the child groups also then.
* The deletion of a Realm Group also deletes its mappings. These deletions do not emit an event each.
* A request that Zentral refuses emits no event.

### SCIM request events

Each SCIM request with a valid token emits one `zentral_scim_request` event. This includes the reads, the writes, and the requests that fail: a refusal (`403`), an unknown realm or resource (`404`), an invalid request (`400`), a conflict (`409`), a body that is too large (`413`) and an error in Zentral (`500`). Use these events to see what the IdP sent, and what Zentral answered.

Zentral emits the event of a failure at once, also when the changes of the request are rolled back. The event of a success comes after the commit, like the `zentral_audit` events. If the commit fails, the IdP gets a `500`, and Zentral emits no event. The request of the event shows the service account of the IdP, the IP address, the user agent, the method and the path. The event links to the Realm, and to the Realm User or the Realm Group of the request, with the keys of their audit events.

The event does not contain the request body, because the IdP can send passwords. The event has these attributes:

| Attribute | Value |
|---|---|
| `realm` | The `pk` and the `name` of the Realm. Not in the event when the Realm is unknown, or when the token is not the token of a service account: Zentral refuses this request before it reads the Realm. |
| `resource_type` | `User`, `Group`, `ResourceType`, `Schema` or `ServiceProviderConfig`. |
| `operation` | `list`, `get`, `create` (`POST`), `replace` (`PUT`), `patch` or `delete`. Not in the event when the endpoint does not accept the method (`405`). |
| `resource` | The `pk` of the Realm User or of the Realm Group: from the URL, or the `pk` of the new Realm User or Realm Group of a creation. |
| `input` | From the request body, when it has them: `userName` and `externalId` for a user, `displayName` and `externalId` for a group. Only the text values. Not in the event when Zentral did not read the body, for example for a refusal (`403`). |
| `patch_operations` | The `op` and the `path` of each `PATCH` operation. Not the `value`. |
| `list` | For a list: `filter`, `start_index` and `count`. Also `total_results` and `items_per_page` when the list succeeds. |
| `status` | `success` for a `2xx` status, `failure` for the other statuses. |
| `status_code` | The HTTP status of the response. |
| `error` | For a failure: `scim_type` and `detail`, from the response, and `errors`, the errors of an invalid request: a list with the `message` of each error, and its `attribute`, for example `userName` or `emails.1.value`, when the error is not about the whole request. A `500` has no `error`. |

A request without a token, or with a token that is not valid, gets a `401` and emits no event, so that a scanner cannot fill the event stores. A request with more query parameters than `DATA_UPLOAD_MAX_NUMBER_FIELDS` gets a `400` before Zentral checks its token, and emits no event either.

To get the SCIM errors, create a probe with the `zentral_scim_request` event type, and a payload filter on the `status` attribute, with the `=` operator and the `failure` value. To get the conflicts only, use the `status_code` attribute and the `409` value.

### Create a Realm Group

1. Select "Groups" from the platform settings menu in the top right corner.  
2. Click the \+ icon to create a new realm group.  
3. Pick the Realm that this group shall be assigned to and give it a Display name.  
4. Click Save

### Create a Realm Group mapping

1. Select "Groups" from the platform settings menu in the top right corner  
2. Click on the Group Name you want to create a mapping for  
3. Click the \+ icon in the Group mappings section to create a new Realm Group Mapping  
4. Fill in the fields with a Claim and Value that match with the configuration of your IdP. Note: the Separator can usually be left blank  
5. Select the target Realm Group from the drop-down  
6. Click Save

Each change in the console of a Realm Group, of its members, of a Realm Group mapping or of a Role mapping emits a `zentral_audit` event. The event of a Role mapping links to the Realm Group and to the Role. The SCIM writes emit events too: see [SCIM audit events](#scim-audit-events).

You can delete a Realm Group in the console only when it has no Realm Group mapping, no Role mapping and no child group. Delete the mappings first, on their own pages: each deletion emits its own event. A child group gets its parent from SCIM, so change it in the IdP. The deletion of a Realm Group in the console does not emit an event for each of its members.

## Roles

Roles are named labels that group users and service accounts. A Role on its own grants no access — you authorize it by writing a [PBAC policy](pbac.md) that references it.

* A Role like "Editors" might be the principal of a policy granting every admin action across the inventory and MDM apps.
* A Role like "Viewers" might be the principal of a policy granting every view action across all apps.

A Role mapping assigns a Role to a Realm Group. Members of a Realm Group inherit the Role mapped to that Realm Group — and through that Role, any PBAC policies targeting it. Zentral evaluates Role mappings when Realm Group memberships change.

### Create a Role

1. Select "Roles" from the platform settings menu in the top right corner.
2. Click the \+ icon to create a new Role and give it a name.
3. Click Save.

The Role is now an empty label. To grant it access, see [Writing a policy](pbac.md#writing-a-policy).

### Create a Role Mapping

1. Select "Groups" from the menu in the top right corner.
2. Click on the Group's Name you want to map the Role to.
3. Click the \+ icon to create a new Role mapping.
4. Select the Realm Group and select the Role.
5. Click Save.

### Who can give a Role

In the console, only a superuser, logged in without a Realm, gives or removes a Role: on the form of a User or a Service Account, with a Role mapping, with a Realm Group mapping, or with the members of a Realm Group. A superuser also creates, changes and deletes the Realm Groups, the mappings and the Roles.

Holding a Role is not holding its access. A `forbid` on a Role, a policy that names an account, or a policy on the type of the account all change what a Role gives, so a comparison of the Roles of two users does not bound what one can give to the other. Until Zentral has a delegated administration, a superuser makes these changes. A superuser cannot log in with a Realm. The IdP controls the memberships that SCIM and the Realm Group mappings write.

## SSO Setup Guides

 * [Entra ID SAML](entra_id_saml.md)
 * [Entra ID SCIM](entra_id_scim.md)
 * [Google Workspace](google_saml.md)
 * [Okta SAML](okta_saml.md)
 * [Okta SCIM](okta_scim.md)
 * [One Login](onelogin_saml.md)
