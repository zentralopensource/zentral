## 2026.6


### Features


#### Core

The PBAC Schema browser documents each action now. It shows what the action authorizes, the context attributes a `when` clause can read, and the values an attribute accepts when the set is closed — for example the artifact types of `MDM::Action::"forceInstallArtifact"`. An optional attribute carries a `?` after its name, which tells you if a `has` guard is necessary. The principals and the resources show the types they are members of, so you can see what a `resource in` clause can name: a `forceCleanSync` policy can be scoped to a machine, or to one of its meta business units.

A task that produces several files has a manifest in its result. The download endpoint of the task gives the manifest with a download URL for each file, and the `file` parameter downloads one file. With an S3 or GCS storage, the manifest also gives the URL of each file in the storage, and the expiration time of the URL when it expires. The tasks pages list the files.

`create_zentral_user` adds the new user to roles with the `--role` option now. Give the name of a role, and repeat the option for several of them. An unknown role stops the command, a role the user already has is skipped, and the roles are in the audit event of the user and in the `--json` output. Use it with `--service-account` to make the account an automation logs in with: the command creates it, adds the roles and prints its first API token.

`list_users --json` gives the id of each user, its `is_active`, `is_superuser`, `is_remote` and `is_service_account` flags, and the names of its roles, in addition to the username and the email. Automation can tell the service accounts from the users now.

A read-only HTTP API is available for the compliance checks. `/api/compliance_checks/compliance_checks/` lists the compliance checks, with the number of machines for each status, and the number of machines with a status from a previous version of the check. `/api/compliance_checks/machine_statuses/` lists the status of each machine for each check, and you can filter it on the serial number of the machine and on the compliance check.

The SCIM endpoints work with Entra ID now. They accept the `PATCH` requests of the users and of the groups. The user lists accept the `externalId eq` filter, and the group lists accept the `externalId eq` filter and the `excludedAttributes=members` parameter. A `PATCH` emits the same `zentral_audit` events as a `PUT`, but a `PATCH` of a group emits an event of the group only when it changes the group: Entra ID sends a `PATCH` for each member, and sends the same members again. See the new Entra ID SCIM guide.

Zentral emits a `zentral_audit` event for each creation and each update of a realm in the console. The event does not contain the realm secrets: its `changed_secrets` attribute lists the keys of the secrets that the change sets, changes or removes.

Zentral emits a `zentral_audit` event for each change in the console of a realm group, of the members of a realm group, of a realm group mapping and of a role mapping. Before, these changes left no trace, and a role mapping gives roles to each member of the realm group.

The SCIM endpoints accept the `DELETE` requests of the users. A deletion deactivates the Zentral user of the realm user with the rules of SCIM, removes the realm user from its realm groups and from the SCIM API, and removes the tags of its realm groups from the devices that it enrolled. The MDM realm group tags skip the deleted realm users, also when a device enrolls later with an enrollment session of a deleted realm user. Zentral keeps the deleted realm user, because the login sessions, the MDM enrollments and the Santa ballots refer to it, and never uses it again: a new realm user with the same username or the same SCIM external ID can be another person. On a realm with SCIM, a login with the username of a deleted realm user fails until the IdP creates a new user with this username. A DEP web enrollment or an account-driven user enrollment that a realm user started stops if the IdP deletes this realm user before the device gets its MDM profile. A Santa ballot of a deleted realm user is not the ballot of a new realm user with the same username. The realm user pages show the deletion, and the `zentral_realm_users` metric does not count the deleted realm users.

Zentral emits a `zentral_audit` event for each SCIM write. The creation, the update and the deletion of a realm user or of a realm group emit one event. Each realm group membership that SCIM adds or removes, each child group that SCIM adds to a realm group or removes from it, and each Zentral user that SCIM changes emit one event too. The deletion of a realm user emits an `updated` event, because Zentral keeps the realm user. The deletion of a realm group emits an event for each of its members and of its child groups too, because the IdP can delete a group without removing its members first. Before, the SCIM writes left no trace, and they deactivate Zentral users and change the members of the realm groups that give roles. The events of the Zentral users show `first_name`, `last_name` and `is_active` now, the events of the realm users show `scim_external_id`, `scim_active` and `deleted_at`, and the events of the realm groups show `scim_managed`.

Zentral emits a `zentral_scim_request` event for each SCIM request with a valid token: the reads, the writes, and the requests that fail, also when Zentral refuses them. The event shows the realm, the resource type, the operation, the resource, the `userName`, `displayName` and `externalId` of the request, the `op` and the `path` of each `PATCH` operation, the filter and the page of a list, the HTTP status and the error. It does not contain the request body, because the IdP can send passwords. A probe on the `zentral_scim_request` events with `status` = `failure` gets all the SCIM errors. Before, the reads, the `PATCH` requests that change nothing and the errors left only a log line. A request without a valid token emits no event.

The SCIM endpoints answer a body larger than `DATA_UPLOAD_MAX_MEMORY_SIZE` with a SCIM error and the `413` status, and a request with more query parameters than `DATA_UPLOAD_MAX_NUMBER_FIELDS` with a SCIM error and the `400` status. Before, Django answered both with an HTML page and the `400` status.

Zentral emits a `zentral_password_reset_request` event for each password reset request, and a `zentral_password_change` event for each password change, with the old password or with a reset link. Before, only the logins left a trace, and a password reset link opens a local account.

An event of a machine has the meta business units of the machine in its linked objects now, under the `meta_business_unit` key. This is the key of the audit events of a meta business unit, so one search finds the events of the machines in a unit and the events about the unit. Zentral adds them in the enrich worker, before the probe matching, and to the incident events of the event too. The events stored before the update do not have them.

A form submitted from a page that is out of date shows a "Page out of date" page now, with a link that reloads the page, or that goes to the login page when the session has expired. The page was opened before the last login, which changes the CSRF token, or before a new CSRF cookie. Before, Django's "CSRF verification failed" page was shown. The form is still not submitted.


Several Zentral deployments can share a Google Cloud project now. The `google_pubsub` queues backend has two new options: `subscription_id_prefix`, the prefix of the IDs of the subscriptions of the deployment, and `subscription_tags`, the tags (`{"tagKeys/…": "tagValues/…"}`) of the subscriptions Zentral creates, so that IAM conditions on the tags can give each deployment access to its own subscriptions only. When a subscription exists, or when Zentral is not allowed to create it because it was created by someone else (Terraform, for example), Zentral verifies that its topic is the topic of the worker, and stops if it is not. Zentral does not change the ack deadline of a subscription it is not allowed to create: it logs an error when the deadline is not the one of the worker.

⚠️ Do not add a `subscription_id_prefix` to an existing deployment. The workers would consume new, empty subscriptions, the events waiting in the old subscriptions would never be processed, and the old subscriptions would keep collecting the new events until they expire. To move a deployment to a prefix, stop the web servers and the Celery workers, which post events too (the DEP sync, for example), let the queue workers empty the old subscriptions, stop the queue workers, change the configuration, start the queue workers, then the web servers and the Celery workers, and delete the old subscriptions.

The grammar of ZQL, the Zentral query language for events, is in `zentral/core/zql/grammar.lark`. It is a Lark grammar, and the development documentation publishes it with its precedence and lexical rules. A string or a key with a surrogate without its pair, for example `"\ud83d"`, is a syntax error. No endpoint runs ZQL queries yet. `lark` is a direct dependency now, at the version that `cel-python` already installs.

`zentral.core.zql` is a Zentral app now, enabled in every deployment like the other core apps. It parses a ZQL query into a syntax tree, and a syntax error gives the line and the column of the mistake. A query has at most 65536 characters. It nests at most 32 levels, and the development documentation says what a level is. The parser refuses `limit 0`, and a number, an index or a duration out of the ranges that the same page lists. Nothing calls the parser yet.

A checker reads the syntax tree of a ZQL query against the source that the query names. It refuses a query that the grammar accepts and that has no meaning, and says why: an unknown field or function, with the nearest name, a comparison between values of two types, an aggregate outside a `stats` stage, or two columns with the same name. For a query that it accepts, it gives the columns of the result, with the type of each one and the paths that it reads. A datetime in a query is written `"2026-12-01"`, `"2026-12-01 10:30"` or `"2026-12-01T10:30:00Z"`, in UTC when it has no offset, and the checker refuses a string in another form where a datetime is expected. A value that a field does not list, for example an unknown event type, gives a warning, and the query still runs. No source is registered yet, and nothing calls the checker.

The ZQL reference is a new page of the development documentation. It describes the stages, the aggregates, the functions, the operators, the paths and the literals of the language, each one with its syntax and its examples, and the types of the values, and it ends with the grammar. Zentral generates the page from the registry of the language, `zentral/core/zql/registry.py`. The checker reads the same registry, so the signature of a function and its documentation are one entry. The tests fail when a construct of the grammar has no entry in the registry, when the checker refuses an example, and when the page is not the generated one. No endpoint runs ZQL queries yet.

The checker of ZQL gives a second tree with the query that it accepts, in `zentral/core/zql/checked.py`, for the code that will compile a query for a store. Each name in it is a path of the source or a column of an earlier stage, each value has its type, a datetime is a number of nanoseconds, and a value of the payload says how to read it, for example as a number in `payload.execution_time > 0.5`. The values of a `coalesce()` have one type now, or none of them has one: the checker refuses `coalesce(payload.a, 1)`, and `coalesce(number(payload.a), 1)` gives the default when the value is missing or is not a number. A test always has a value, so it can only be the last value of a `coalesce()`. `bool()` is a new function: it reads a value of the payload as a bool, for example in `coalesce(bool(payload.enabled), true)`. Nothing compiles the tree yet.

The base class of the event stores has the methods that a store implements to run ZQL queries: `compile_zql()`, `run_zql()` and `zql_limits()`, and the `zql` attribute that says that it does. A result has its rows and its cost, and each part of the cost has what the query used and the limit of the store. A store refuses a query with one of three errors: the query is too expensive, too many queries run at the same time, or the store does not answer. No store runs ZQL queries yet.

`zentral.core.events` is a Zentral app now, enabled in every deployment like the other core apps. No configuration change is necessary.


#### Documentation

The documentation is published at https://www.zentral.com/docs/zentral/ now, and built with [Hugo](https://gohugo.io/) instead of mkdocs. The pages live in `docs/content/`, and the layouts in `docs/layouts/`. The website build mounts the two directories into its own site.

`docker compose -f docker-compose.docs.yml up` serves a live preview on http://localhost:1314. The same build runs on each pull request that touches the documentation, with warnings promoted to errors: an internal link that does not resolve to a page, or a raw HTML tag, fails the build instead of reaching the site. `docs/README.md` explains how to write a page, and what is pinned where.


#### Inventory

The inventory JMESPath compliance check publishes the same `zentral_audit` events as the other objects now, from the web console and from the API.

The full inventory export can be limited to a list of tables, with the `tables` attribute of the API request or the `--table` option of the `export_full_inventory` command. The task result carries a manifest with the tables, their row counts and their columns, and the files of the archive with their size and SHA-256 digest. The archive contains the manifest as `manifest.json`.

The full inventory export has a `PARQUET` format, with the `export_format` attribute of the API request or the `--format` option of the command. Each table is a set of Parquet files in a directory of the storage, with typed columns. The task result carries the manifest, with the location of the directory, the columns of each table and the files. The task result endpoint downloads the files one by one, and a tool with access to the storage reads them in place.

The full inventory export has a `CSV` format too. Each table is a set of `.csv` files in a directory of the storage, like the Parquet export, and the task result carries the same manifest. Each file starts with the header row: you can open one file of a table on its own, and a reader that skips the header of each file reads all the files of a table together. A `NULL` and an empty string are both an empty field, because a CSV does not make the difference. Use the Parquet export when you need the types.

Zentral publishes an `archive_machine` event when it removes the current machine snapshots of a machine. The event carries the list of the inventory sources it removed, and the machine serial number. The web console and the `machines/archive/` API endpoint publish it with the user that made the request. Before, an archive operation left no trace.


#### Jamf

Zentral removes the Jamf current machine snapshot of a machine that the Jamf API does not have anymore. Before, the machine stayed in the inventory. It was in the difference between the inventory and the Jamf group at each group update, and Zentral asked the Jamf API for it again each time. The request always failed, and the machine was never removed.

Only a `404` response from the Jamf API removes the snapshot. The other API errors do not change the inventory, so an interruption of the Jamf service cannot remove the machines of a fleet. The machine snapshots and their commits stay: a new inventory update from Jamf makes the machine current again. Zentral publishes an `archive_machine` event for each machine it removes.


#### MDM

A data asset can be created and updated with its content in the request now, base 64 encoded in the new `source` attribute, and not only with a `file_uri` that points to an object in an S3 bucket. `file_uri` and `source` are mutually exclusive, and one of them is required. Zentral computes `file_sha256` from a `source`, and requires it only with a `file_uri`. A `file_sha256` given with a `source` is verified against the content. A data asset created from a `source` has no filename.

The `file_uri` and `file_sha256` attributes of the data asset endpoints are not required fields anymore. A request without `file_uri` and without `source` gives one error for the two of them, and not one "This field is required." for each attribute.

Zentral uses version 10 of the Apple device assignment protocol now, and not version 3. Apple sends more device attributes with it. The web console and the DEP device endpoints show them: the Wi-Fi, Bluetooth and Ethernet MAC addresses, the EID, the IMEI and MEID numbers, the MDM migration deadline, and if the device replaces another one. The list endpoint has a new `is_replacement_device` filter.

The MDM migration deadline is the one Apple reports. Apple keeps reporting it when it is removed in Apple Business Manager, and clears it only when the device changes MDM server, so Zentral shows it until then too. A refresh of the device keeps it: Apple leaves it out of the device details.

Only the devices that a synchronization reports get the new attributes. A delta synchronization reports the devices that changed, so a full synchronization (`?full_sync=true`) is necessary to get the attributes of all the devices. It posts one `dep_device_change` event per device, one time only: the new attributes get their value, and the `os` of an iPad changes from `iOS` to `iPadOS`.

Apple can throttle the assignment of the default enrollment. Zentral counts the throttled devices apart from the failed ones now, and assigns them again after the delay Apple gives.

An operator can force the install of an artifact on an enrolled device or on an enrolled user. Use it when a target artifact is stuck: a certificate distributed via DDM that failed and does not recover, a Store App that never updates, or an installed profile that must be applied again. The *Force install* button is on the artifact rows of the device and user pages, and the new `force_install` API endpoints do the same. The action is gated by the new `MDM::Action::"forceInstallArtifact"` PBAC action, with the artifact type, ID, name and the channel in the context. The stale pending commands linked to the artifact are deleted, and the target is notified.

New paginated API endpoints list the target artifacts of the enrolled devices and of the enrolled users, with device or user, artifact, status and pending forced install filters. Filter on an artifact and a status to find the devices where it is stuck, fleet wide.

The `target_artifact_update` events carry two new attributes: `force_install_requested_at`, set while a forced install is pending, and `retries_exhausted`, `true` on the failure of the final install attempt of an artifact, when no automatic retry will follow. The event of a forced install request carries the full request context of the operator.

Two new PBAC actions gate the block and the unblock of a device: `MDM::Action::"blockEnrolledDevice"` and `MDM::Action::"unblockEnrolledDevice"`. A role can block a device, and not let it enroll again. The two actions take the inventory machine resource, so a policy can be scoped to a machine or to a meta business unit. They are members of the `UserActions` and `AdminActions` groups.

A software update enforcement can be limited to the devices that run an OS version in a range, with the new *Minimum device OS version* and *Maximum device OS version* attributes. One blueprint can keep the macOS 26 devices on the latest macOS 26 update and the macOS 27 devices on the latest macOS 27 update, each with its own enforcement. When several enforcements of a blueprint match a device, the tags rank first, then an enforcement with a range before one without, so a tagged enforcement can upgrade a device to the next major version. An enforcement with no tag in common with the device is never selected. The page of an enrolled device shows the enforcement that Zentral selected for it, with the target of its declaration.

The enrolled device page shows the software update status of a device: the install state, the pending update, and the number, the date and the reason of the software update failures. Zentral reads them in the DDM status reports, so they change when the device reports a change. The FileVault status of an enrolled device is a stored value now, updated by the DDM status reports and by the security information command. The `filevault_enabled` attribute of the enrolled device API uses it.

Zentral keeps the DDM status reports of the enrolled devices and users on iOS, iPadOS and tvOS 17 or later, and on macOS 14 or later. The older versions do not mark their full reports, so their reports are not kept. The new `cleanup_mdm_status_reports` command deletes the reports older than 30 days, or than the `status_report_retention_days` of the MDM configuration. For each device and user, it keeps the newest full report received before that date and every report after it, because the status is rebuilt from them. Run the command once a day: without it, Zentral does not delete the reports. Two runs at the same time give the same result as one run. The command posts an `mdm_status_report_cleanup_started` and an `mdm_status_report_cleanup_finished` event.

The enrolled device page shows the date of the latest DDM status report that Zentral keeps, and if it is a full report. When it is not a full report, the page shows the date of the latest full report, or that Zentral keeps no full report for the device.

Zentral uses the Apple device management schema of the 27.3 release now. The `com.apple.configuration.account.settings` and `com.apple.configuration.battery.settings` declarations are available. The `RemoteTutorial` and `SiriMic` Setup Assistant panes of tvOS 27.3 can be skipped in an Automated Device Enrollment profile.


#### Monolith

Every key of a sub manifest package has the same scope: a condition, excluded tags and shards. You can remove a package from a part of your fleet first, then increase the shard. Excluded tags that you set for a *Managed Uninstalls* package through the API apply now. The machines that carry those tags keep the package.

A sub manifest package can use more than one key, one time for each key, and each key keeps its own scope. Use `optional_installs` and `managed_updates` together to offer a package in Managed Software Center, and to keep it up to date after a user installs it. Munki updates a `managed_updates` package only if a version of it is already installed.

Zentral adds a `default_installs` package to the `optional_installs` of the sub manifest, because munki installs it only if it is an optional install too. If the sub manifest has its own `optional_installs` package with the same name and the same condition, Zentral keeps that one, with its own scope.

The Monolith API publishes the same `zentral_audit` events as the web console now. The catalogs, the conditions, the enrollments and the manifest enrollment packages changed with no record of it.

The version of a PkgInfo in the *PkgInfos* list and on a PkgInfo name page links to its data now: the pkginfo as it is stored in Zentral, the pkginfo as it is served in the catalogs, and the differences between the two. Use it to see the rewrites monolith applies, for example the `installer_item_location` it points at its own repository endpoint.

The raw pkginfo carries the installation checks and the pre/postinstall scripts, so the new `Monolith::Action::"viewPkgInfoData"` PBAC action gates the page, and it is not part of the viewer action groups. It takes the PkgInfo as its resource, with its repository and all its catalogs as parents, and the repository with its meta business unit as parent, so a policy can be scoped to one PkgInfo, to a catalog, to a repository, or to the meta business unit. A `forbid` policy on a catalog takes a restricted catalog back. The action has no API endpoint, and no service account can reach it.


#### Munki

The Munki API publishes the same `zentral_audit` events as the web console now, for the enrollments.

The Munki web console publishes a `zentral_audit` event when a user creates an enrollment, deletes an enrollment, or increases the version of an enrollment. These three changes had no record.

The audit events of a Munki enrollment are also on the page of its configuration now, like the Osquery, Santa and Turbo enrollments. The Munki enrollment gave no link to its configuration, so its events were only on the enrollment.

The installcheck script of the Munki enrollment package finds the Turbo agent in `/Applications/Turbo.app` too. It only looked at `/opt/zentral/lib/Turbo.app`. On a machine with the agent in `/Applications`, Munki installed the enrollment package, and its postinstall script replaced the preflight and the postflight of the agent. The script is in the pkginfo of each enrollment package: run `rebuild_manifest_enrollment_packages` after the update, before a machine gets an agent in the new location.


#### Osquery

Zentral publishes a `zentral_audit` event when a user creates, updates or deletes an Osquery object from the web console: automatic table constructions, configurations, configuration packs, enrollments, file categories, packs, pack queries, queries and distributed query runs. Each event carries the full value of the object before and after the change, and the user, the source IP and the request that made it.

A run that stops other runs of the same query — the "Halt current runs" option — now publishes one event for each stopped run. Before, the other runs ended with no record of it.

An import of a standard Osquery pack publishes a `zentral_audit` event for each object it changes, next to the `osquery_pack_update` event that reports the import. The import changed packs, queries and pack queries with no audit trail, and it is the only way to change several of them at once.

The Osquery API publishes the same `zentral_audit` events as the web console now. The nine endpoints of the automatic table constructions, the configurations, the configuration packs, the enrollments, the file categories, the packs and the queries were the last ones that changed an object with no record of it.

The macOS Osquery enrollment package keeps the Osquery database when the machine is already enrolled with the same enrollment on the same Zentral server. Before, the package deleted the database at each installation, so the machine enrolled again each time Munki installed the package, for example after a change to a flag of the configuration. The machine keeps its node key now, and gets the new flags without a new enrollment. The package still deletes the database when it is for a different enrollment or for a server with a different FQDN. A machine gets the tags and the business unit of its enrollment when it enrolls: a change to the configuration or to the enrollment does not apply them again to the enrolled machines.

The macOS Osquery enrollment package loads the Osquery extensions that it finds in `/opt/osquery-extensions` on the machine. Zentral does not distribute the extensions: install them with your own packages, for example with the `macadmins-extension` recipe of the Zentral AutoPkg recipes. The package only loads a file that ends with `.ext`, that `root` owns and that the group and the other users cannot write, in a directory with the same owner and the same permissions. Its postinstall script writes the paths in `/usr/local/zentral/osquery/extensions.load`, and the package sets the `extensions_autoload` flag to this file. With Monolith, the installcheck script installs the package again when an extension is added, replaced or removed, at the Munki run after the one that changed the extension. If the configuration has its own `extensions_autoload` option, the package keeps it and does not manage the extensions. Rebuild the Monolith enrollment packages with the `rebuild_manifest_enrollment_packages` command to get the new scripts.


#### Santa

The `Full sync interval` of a Santa configuration is an average now. Zentral sends it in each preflight response multiplied by a random factor between 0.85 and 1.15, and never less than the 60 s minimum of Santa. Under 71 s, this minimum makes the average higher than the configured value: 60 s to 69 s for a 60 s interval. `santactl status` shows the interval of the last preflight, not the configured one. Before, the machines that synced at the same time — after a restart of the server, or a new sync payload — kept syncing at the same time, one interval later, again and again.

The Santa API publishes the same `zentral_audit` events as the web console now, for the enrollments.

The Santa web console publishes a `zentral_audit` event when a user creates an enrollment. This change had no record.

A clean sync — `CLEAN` or `CLEAN_ALL` — can be queued for an enrolled machine from its machine page or from the API, and cancelled before its next preflight. The new `Santa::Action::"forceCleanSync"` PBAC action gives the permission, and accepts a meta business unit and a sync type.

New `/api/santa/enrolled_machines/` endpoint.

The enrolled machine and sync state metrics are bucketed by the age of the last postflight now, like the active machine metric. A machine that stopped reporting kept its Santa version in the totals forever. The `le` label selects the machines that reported in the last 1, 7, 14, 30, 45 or 90 days, and `+Inf` counts all of them.

The Santa configuration sets the button of the block notification now. Zentral sends it in the preflight response, so a machine that enrolls through another MDM gets it too. The event detail source picks where the button comes from: local configuration sends nothing and leaves the button to the configuration profile, voting portal sends a link to the user portal, custom sends your own URL and label, and none removes the button.

Local configuration does not remove a button that a machine already has. Force a clean sync to do that.

A Santa configuration can give a different client mode to some of its machines now. A scoped client mode has the scope fields of a rule – serial numbers, primary users and tags, each one with an exclusion – a client mode, and its own block notification button. Zentral resolves one mode for each machine when it answers the preflight, so there is no payload to distribute, and the Santa agent keeps no scope of its own. If more than one entry is in scope, the narrowest match wins, then Lockdown, then the first name in alphabetical order.

Four new PBAC actions manage the entries. `Santa::Action::"createScopedClientMode"` takes the configuration as its resource. `"viewScopedClientMode"`, `"updateScopedClientMode"` and `"deleteScopedClientMode"` take the entry, which has the configuration as its parent, so one policy covers every entry of a configuration. The configuration is the boundary: a role that can write the entries of a configuration can give any client mode to any of its machines. These actions have no Django permission. `"viewScopedClientMode"` is a member of the `Santa::Action::"AdminActions"`, `"UserActions"` and `"ViewerActions"` groups, and the three actions that write are members of `"AdminActions"` only, like the actions on the rules. A policy that uses a group covers them, but a policy that names each action must be extended.

The Santa configuration form accepts a blocked path regex in Lockdown mode now. The Santa agent evaluates the blocked path regex before the allowed path regex, and before the client mode. In Lockdown mode it is therefore the only way to block by path a file that the scope stage allows – a file that is not a Mach-O file is allowed in every mode. The rule also read the client mode of the configuration, which a scoped client mode changes for some of the machines.

A Santa configuration can add a path allow or block regex for some of its machines now. A scoped path regex has the scope fields of a rule – serial numbers, primary users and tags, each one with an exclusion – a policy, Allow or Block, and a pattern. Santa accepts one pattern for each policy, so Zentral combines the pattern of the configuration and the patterns of the entries in scope when it answers the preflight. Two entries with the same pattern are two statements about one path: the narrowest match wins, and at equal match Block wins over Allow. Every other entry in scope is included.

The combined pattern is anchored once, at the start of the path, and the entries are in the alphabetical order of their names so that the pattern is the same between two preflights. Zentral compiles each pattern when it is saved. A capture group and an inline flag group without a scope are refused, because the entries are combined: use `(?:abc)` and `(?i:abc)`.

Four new PBAC actions manage the entries. `Santa::Action::"createScopedPathRegex"` takes the configuration as its resource. `"viewScopedPathRegex"`, `"updateScopedPathRegex"` and `"deleteScopedPathRegex"` take the entry, which has the configuration as its parent, so one policy covers every entry of a configuration. These actions have no Django permission. `"viewScopedPathRegex"` is a member of the `Santa::Action::"AdminActions"`, `"UserActions"` and `"ViewerActions"` groups, and the three actions that write are members of `"AdminActions"` only.

A target can have several rules in a configuration now, one per policy at most. Each rule is a statement about a population, and Zentral keeps one rule per target for each machine: the narrowest match wins, then the strictest policy – Blocklist, Silent blocklist, CEL, Allowlist, Allowlist compiler. An exception to a block rule for a population is an allow rule for that population on the same target, and it works in Lockdown, where an exclusion alone left the machine without a rule. Nested exceptions go inside the rules, each level narrower than the previous one. A target with a voting rule takes no other rule. The `Create a rule` menu of a target page offers a configuration when the target has a policy left in it, and the rule form offers those policies only.

The scoped client modes and the scoped path regexes have a REST API now: `/api/santa/scoped_client_modes/` and `/api/santa/scoped_path_regexes/`, with the same four PBAC actions as the console and no Django permission. `configuration_id` is a required parameter of the two list endpoints, and an entry the caller is not allowed to see is absent from the results. An entry cannot change configuration: another one in the body of a `PUT` is a 400 – delete the entry and create it again. A `PUT` is a full update: the attributes Zentral validates together – the scope, and the event detail of a client mode – are required, so a check never reads a value the caller did not send.

Santa > Machines lists the machines that are enrolled, with filters on the configuration, the age of the last synchronization, the client mode, the Santa version and the synchronization state. One row is one machine: one serial number. A search that has only one result opens the page of that machine. The page of a machine gives what it reported at its last preflight, the inputs of the scope – serial number, primary user and tags – and the client mode and the block notification button Zentral configured for it, each one with a link to where it comes from: the configuration, or the scoped client mode that decided. The existing `Santa::Action::"viewEnrolledMachine"` PBAC action opens both pages.

The machine count of a Santa configuration counts machines now, not enrollments: a machine that enrolled twice was counted twice on the Santa index. The count links to the machine list, filtered on the configuration.

The link from a Santa target to one of its rules opens the rules of the configuration filtered on the target and the policy now. It was an anchor on the rule, and the rules of a configuration are paginated: the link landed on the first page, on rules that were not the one it was about, whenever the rule was on another page.

The page of a Santa machine has a Rules tab and a Path regexes tab now. The Rules tab gives one row for each target the machine has a rule for, on the server, on the device, or on both: the policy and the version of the server, what decided for the machine — a serial number, a primary user, a tag, or every machine for a rule with no scope field — the policy and the version of the device, and the state — on device, not yet on device, still on device, or skipped for a `CEL` rule the Santa version of the machine cannot evaluate. The candidates come from the statement the rule download reads, so the tab cannot disagree with what the next synchronization sends. The policy links to the rule that decided, and a target with more than one rule in the configuration gives their number next to the field that decided, with a link to all of them. The filters — target type, policy, voting, state — and the identifier search give the count of each value.

The Path regexes tab gives one row for each part of the two patterns Zentral sends: the patterns of the configuration itself, and the scoped path regex that won each pattern with the field that decided for the machine. Both tabs give what the machine gets with `Santa::Action::"viewEnrolledMachine"` alone — the policies, the versions and the patterns are the state of the machine — and need the permission of a rule or of an entry only to name it and to link to it.

A serial number with several enrollments has one current enrollment now: the one with the most recent preflight, the row the device talks to. The machine page lists the others as history. The Santa section of the inventory machine page and the clean sync actions use it too. Before, they took the row that was saved last, and an operator who queued a clean sync on an old row made it the one they read. The Santa section said "N machines found!!!" instead.

The rules of a Santa configuration are a table now, with one row for each rule and two cells: the rule and its scope. The rule cell gives the policy, the ruleset, the type and the name of the target, the identifier of the target, the CEL expression, the custom message and the description. Each text carries its name, the way the sections of a scope do, because a rule can have three of them. The scope cell is the one the scoped client modes and the scoped path regexes use. Before, each rule was a panel with a properties table, and it listed every file behind the target: a cdhash that many bundles ship filled the page with the same name and the same path, over and over. The page of a target says what a target is, and the identifier links to it. The list reads the tags of its rules in one query, where each rule cost two more queries before.

The rules of a Santa target use the same two cells, with the configuration of the rule in the place of the target. The tab needs the `santa.view_rule` permission now. It is a list of rules, and the page asks for `santa.view_target` only: a user with the permission to add a rule, but not to view one, had the `Create a rule` menu on that page, and does not have it anymore.

The page of a Santa configuration has four tabs now: Overview, Rules, Scoped client modes and Scoped path regexes. The Overview gives the attributes of the configuration, its voting groups and its enrollments. The three other tabs are paginated, and each one has a search: the rule search for the rules, the mode for the scoped client modes, and the policy and a text for the scoped path regexes. The title of each of these tabs gives its number of items. A link to a scoped client mode or to a scoped path regex opens its tab with a search that finds it, as the link to a rule does. Before, the scoped client modes and the scoped path regexes were all on the page of the configuration, and the rules were on a page of their own.

The new `update_target_counters` option of the `zentral.contrib.santa` app stops the updates of the target counters. To update them, each event upload locks a database table until the end of its request, so the event uploads wait for each other. With `false`, the event uploads create the targets but do not lock the table. The counters and the last seen time stop changing, and the Targets page and the targets export do not show them.


#### Turbo

Two new kinds of job collect files from a machine. A **sysdiagnose** collects a `sysdiagnose` archive. It has no options. A **file export** collects the files that match a list of path patterns, with a list of what it collected. Its options are `patterns` and a maximum uncompressed size.

Create them with the `/api/turbo/sysdiagnoses/` and `/api/turbo/file_exports/` endpoints. *Turbo > Sysdiagnoses* and *Turbo > File exports* list them. Each kind has its own permissions, like the scripts. A change to the options of a file export bumps its version. Only a machine that has not reported a result yet gets the new options.

A sysdiagnose and a file export run one time only: Zentral refuses to attach one to a recurring job.

A new kind of job, **OS log**, collects the unified log of a machine with `log show --style ndjson`. The agent uploads the file as a zip archive. Its options are `predicate`, `start`, `end`, `last`, `level` (`default`, `info` or `debug`) and `max_size`, the maximum uncompressed size (1 GiB by default). The agent gives them to `log show` as they are, and `log show` applies its own rules when they overlap. A predicate, a start, or a last is required. `max_size` is between 1 MiB and 2 GiB. `start` and `end` are less than 10 years ago and less than 1 day in the future, and `end` is at least 10 seconds after `start`. `last` is a number with an optional `s`, `m`, `h` or `d` unit, or `boot`, from 10 seconds to 10 years. An archive that stops at `max_size` is marked `truncated`. Create one with the `/api/turbo/os_logs/` endpoint. *Turbo > OS logs* lists them. Like a sysdiagnose and a file export, an OS log runs one time only.

A PUT on a sysdiagnose, a file export or an OS log carries every attribute: an attribute that is not in the body is a 400.

The one-time jobs and the recurring jobs have typed PBAC actions. `Turbo::Action::"createOneTimeJob"` and `Turbo::Action::"createRecurringJob"` take the configuration as their resource, and carry the job in `context.job`. `Turbo::Action::"viewOneTimeJob"`, `Turbo::Action::"updateOneTimeJob"`, `Turbo::Action::"deleteOneTimeJob"` and the three recurring actions take the schedule, which is a member of its configuration, with its job in `resource.job`. A policy can allow one kind of job and refuse another, or allow one configuration and not another. A policy needs no guard: `when { context.job.kind == "sysdiagnose" }` allows that kind and nothing else on a create, and the role still opens the scheduling page. The lists show only the schedules that the user can see. The job counts of the Turbo overview, and the *Scheduled in* filter of the script, mSCP check, sysdiagnose, file export and OS log lists, read only these schedules, in the console and in the API. In the API, an unknown id in these filters, and in the `configuration` and `job` filters of the schedule lists, gives an empty list, not a 400. Every kind is covered, scripts and mSCP checks included, in the console and in the API.

A sysdiagnose, a file export and an OS log upload what they collect. The file does not travel in the result: the agent asks the new `/public/turbo/uploads/` endpoint for a destination, sends the file there, and reports the upload in the result. Zentral asks for the destination one time for each artifact of each run, and never in the configuration payload, which is cached and served again to every machine in scope. The request is built from the blocks of the result: the `run` block, and the `upload` entry without its key, so the agent sends the same two values to the endpoint and in the result. A retry for the same run and artifact gets the same key, and must declare the same size and SHA-256: other bytes are another artifact, and they need a run of their own.

When the storage backend is S3, the agent sends the file directly to the bucket and Zentral reads none of it. The size and the SHA-256 are signed into the destination as headers, so the storage itself refuses a body that does not match what the agent declared. Zentral forces version 4 signatures for this, because the version 2 signature that botocore still selects in `us-east-1`, and behind a custom endpoint, signs neither the length nor the digest. When the storage backend cannot sign a `PUT`, Zentral hosts the destination itself. Only S3 can sign one for now, so a Google Cloud Storage deployment always takes the hosted destination. The limit is then the `DATA_UPLOAD_MAX_MEMORY_SIZE` of the deployment, 10 MiB by default, and that is the number the configuration publishes: the agent must not learn a ceiling from us that the deployment does not honour. Raise it only together with the `client_max_body_size` of your reverse proxy. Use the hosted destination only in development, or for a small on-premises installation. The agent sees the same shape in the two cases.

The configuration payload publishes `upload_max_size` and `upload_digests` now, so the agent can refuse a file that is too large before it collects it, and read the file one time to compute every digest.

The result of a run that collects files carries a `run.id`, and one `result.uploads` entry for each artifact. The entry reports the upload, or the reason it failed. Zentral compares the key the agent echoes with the key it built, and refuses an echo that does not match. Partial success is a normal outcome: a `file_export` that sends its manifest and fails on its archive keeps the manifest. The report of the agent is the first axis; whether the storage agrees is a second axis.

Zentral verifies the upload. It compares the size and the SHA-256 of the stored object with the ones the agent declared when it asked for the destination. Those values were signed into the upload, so the storage refused any body that did not match them, and they came back a second time in the result: verification is where the two copies meet, and on a storage that signs, Zentral reads no part of the file to do it. With Google Cloud Storage, the configuration payload publishes `crc32c` in `upload_digests`, and Zentral compares the CRC32C that the storage recorded with the one the agent declared: it reads no part of the file there either. Only with the file system storage does Zentral read the object and hash it, which is a local read under the low size limit. A result that echoes a size or a digest which is not the one it asked for is a mismatch too, whatever is at the key.

The upload carries the outcome next to its status, and each `result.uploads` entry of the result event carries it too, as `verification`: `verified`, `mismatch` when something else is at the key, or `missing` when nothing is. A storage that times out, a key the deployment cannot read, an object with no stored digest, and an upload to Google Cloud Storage with no declared CRC32C all leave the verification `pending` with a log entry, and no `verification` on the event: recording a transient failure as `missing` would make the row say for ever that a file which is very probably there is gone. A bucket policy without `s3:ListBucket` makes S3 answer 403 for a key that does not exist, so such a deployment never sees `missing` — the upload stays `pending`.

Verification never reopens a one-time job. The job was done on that machine when the agent reported, whatever the storage says afterwards.

With an S3 storage backend, an artifact of 128 MiB or more goes up in parts of 64 MiB. A failed part is sent again alone, and the agent can ask for new URLs for the missing parts only. Zentral decides the mode, and its answer gives the URL of each part.

When all the parts are sent, the agent calls the new `/public/turbo/uploads/complete/` endpoint, and Zentral assembles the file in the background. The storage refuses the file if its CRC-64/NVME is not the one that the agent declared, so a large artifact needs a `crc64nvme`. A file that the storage cannot assemble gets the new `assembly_failed` verification.

If the storage does not answer, the upload stays `pending`. Run the new `sweep_turbo_uploads` command every hour to try again. You can run it on more than one server at the same time.

The page of an enrolled machine lists the artifacts that its jobs collected, with a download link. The new `Turbo::Action::"viewJobUpload"` PBAC action shows an artifact, and the new `Turbo::Action::"downloadJobUpload"` action downloads it. The Viewer group has only the first, because a sysdiagnose has the data of the person who uses the machine. An artifact that a user cannot see is not on the page. The download needs only the second action, in the console as in the API. Each download posts a new `turbo_artifact_downloaded` event.

In a policy, the resource of the two actions is the upload. It is a member of its machine and of its schedule, and the schedule is a member of its configuration. So one `forbid` on a configuration covers the scheduling and the artifacts. It has the artifact name and the job, so a policy can also read `resource.job.kind`.

The new `/api/turbo/one_time_jobs/<pk>/machines/` and `/api/turbo/recurring_jobs/<pk>/machines/` endpoints give the state of a job on each machine, as the machine page does. For a one-time job, each machine has the artifacts that the job collected, with a download URL. Two new PBAC actions, `Turbo::Action::"viewOneTimeJobMachine"` and `Turbo::Action::"viewRecurringJobMachine"`, control the machines, and the two artifact actions control the artifacts. The machine page shows a state only when the same action permits it.

The two endpoints filter the machines in the database when the policies use only `in`, `==`, `is`, `!=`, `&&`, `||` and `!` on the resource, its job and the kind of its job. A call then reads only the machines of its page. With another expression, for example `has` or `like`, Zentral decides for each machine of the job, and a call takes more time. The lists of the one-time jobs and of the recurring jobs filter the same way.

If you manage your own deployment, add rules to the bucket. Zentral does not delete the artifacts: an `Expiration` rule on `turbo/uploads/` deletes them, for example after 14 days. An `AbortIncompleteMultipartUpload` rule on the bucket deletes the parts of an upload that the agent never reports. On a bucket with versioning, an `ExpiredObjectDeleteMarker` rule deletes the delete markers.


### Backward incompatibilities

#### 🧨 Realm user and Santa bundle event object keys

The `zentral_audit` events of the realm group members linked the realm user under the `realms_realm_user` key, and the Santa events under the `realm_user` key, so a search found one half of the events only. The two use `realm_user` now. Update a probe or a query that filters on `realms_realm_user`.

The Santa events link a bundle target under the `santa_bundle` key now, not under `bundle`, and a metabundle target under the `santa_meta_bundle` key, not under `metabundle`. Update a probe or a query that filters on `bundle` or `metabundle`.

No backfill is necessary: the stored events keep the old keys, and they disappear with the retention of the event store.

#### 🧨 The enrollment secrets have their own PBAC actions

The secret of an enrollment is read with a typed PBAC action on the enrollment, at the user level: `viewEnrollmentSecret` in Santa, Osquery, Munki, Monolith and Turbo, and `viewOTAEnrollmentSecret`, `viewDEPEnrollmentSecret` and `viewUserEnrollmentSecret` in MDM. The enrollment is a member of the meta business unit of its secret. The read-only roles do not get these actions: the `ViewerActions` groups do not have them.

- The action gives the secret only. The view permission of an enrollment, for example `santa.view_enrollment`, still opens it, and gives a `null` secret in the API without the action. The response of a create and of an update has the secret with the action only: the add and change permissions do not read the secret.
- The downloads that hold the secret need the view permission and the action: the Santa, Monolith and Turbo plist and configuration profile, the Osquery package and scripts, the Munki package, and the MDM OTA profile. So does the MDM DEP check page. A 403 without one of them. The user enrollment page shows its service discovery URL with the action only. The console shows a download link only with the action.
- Each response that returns a secret sends an `enrollment_secret_viewed` event. A download refused for the secret is logged.

A policy that grants the `AdminActions` or the `UserActions` group of a module needs no change. A policy that names the actions one by one must name the new one. The service account of the Terraform provider needs these actions before the upgrade: it reads the secrets to build the configurations of the agents.

#### 🧨 Only the `AdminActions` groups read the Terraform state

`Terraform::Action::"viewState"` is in the `AdminActions` groups only: the state holds each secret that the Terraform provider wrote. A read-only or a user role does not read it anymore.

#### 🧨 PBAC refusals are logged at the `WARNING` level, by `zentral.pbac.utils`

A PBAC refusal is logged at the `WARNING` level now, not `ERROR`: it is an answer of the policies, not a fault of Zentral. The refusals of the API permission classes are logged by `zentral.pbac.utils` now, like the others, not by `zentral.utils.drf`. The SCIM refusal of a caller that is not a service account stays with `zentral.realms.scim_views`, at the `WARNING` level too. The line names the request that was decided, for example `Permission denied Request <User::"12" Inventory::Action::"updateTag" Inventory::Tag::"34"> Denied`. An unknown resource is `?`, and a request with an unknown context ends with `(preview)`. An alert on the refusals must match these loggers at the `WARNING` level, or the `Permission denied` message. A list, a select or a hidden control that Zentral filters logs nothing.


#### 🧨 The CEL condition of an OIDC API token issuer needs `viewOIDCAPITokenIssuerCondition`

The CEL condition of an OIDC API token issuer names the workloads that get an API token of its service account, for example a repository and a branch. It shows an attacker which workload to compromise. The new action `Accounts::Action::"viewOIDCAPITokenIssuerCondition"`, a member of `Accounts::Action::"AdminActions"` and `Action::"GlobalAdminActions"` only, gives it:

- `/api/accounts/token_issuers/oidc/` and `/api/accounts/token_issuers/oidc/<uuid:pk>/` return the `cel_condition` key only for an issuer whose condition this action allows. Else the key is absent. An empty `cel_condition` still means that the issuer has no condition.
- The page of an issuer shows the condition only to a role with this action.
- The resource of the action is `Accounts::OIDCAPITokenIssuer`, a member of its service account, and so of the roles of this account.

`Accounts::Action::"viewOIDCAPITokenIssuer"` does not change: a role with `ViewerActions` still sees the issuers, with their issuer URI and their audience. These two fields are not secrets: an identity provider such as GitHub Actions signs a token for any audience. A service account that reads `cel_condition` with the API needs the new action in one of its policies. The Terraform provider and goztl do not read the issuers.

The API names the fields of an issuer one by one: a new field of the model is not returned until it is added to the list.


#### 🧨 A refusal on an integer id gives the answer of an unknown id

These endpoints name their objects with integer ids, which a caller can guess. A refusal gives the same answer as an id that does not exist now, so a caller cannot learn which objects exist. The refusal is still logged.

- `/api/santa/scoped_client_modes/<id>/`, `/api/santa/scoped_path_regexes/<id>/` and `/api/santa/enrolled_machines/<id>/force_clean_sync/`: a refusal is a 404, not a 403. The body of a `force_clean_sync` request is validated before the enrolled machine is read: an unknown `sync_type` is always a 400.
- The `POST` of `/api/santa/scoped_client_modes/` and `/api/santa/scoped_path_regexes/`: a refusal is a 400 on the `configuration` attribute, the error of a configuration that does not exist, not a 403.
- The `configuration_id` parameter of the two lists does not load the configuration anymore: an unknown configuration gives an empty list, like a configuration without visible entries, not a 400. A value that is not a number is still a 400.
- `/api/mdm/devices/<id>/block/`, `/api/mdm/devices/<id>/unblock/`, and the `force_install/` endpoints of `/api/mdm/devices/<id>/artifacts/` and `/api/mdm/users/<id>/artifacts/`: a refusal is a 404, not a 403.
- In the console, a refusal is a 404, not a 403, on the machine tag buttons, the create, update and delete pages of the Santa scoped client modes and scoped path regexes, the Santa clean sync actions of a machine, and the MDM block, unblock and force install pages. These 404 pages do not show the name of a model anymore.


#### 🧨 Only the `AdminActions` groups give `viewPolicy`

`Accounts::Action::"viewPolicy"` is a member of `Accounts::Action::"AdminActions"` and `Action::"GlobalAdminActions"` only now. Before, it was also a member of the `UserActions` and `ViewerActions` groups, like the other view actions. The policies show who can do what in the deployment. A role with `UserActions` or `ViewerActions` does not see the policies, the Schema browser, or the policies on the pages of a role and of a user, anymore. A policy that names `viewPolicy` does not change. To keep this access for a role, add `Accounts::Action::"viewPolicy"` to one of its policies.


#### 🧨 A superuser cannot log in with a realm

A realm login that finds a superuser fails now, and the realm session of a user stops when the user becomes a superuser. A superuser logs in with a password. Through a realm, the IdP would control each superuser account. A user that a realm login made has no password, so it cannot be a superuser: the update page of such a user does not show the superuser status, and `create_zentral_user --superuser` refuses such a user and exits with the code 16. The upgrade removes the superuser status from each remote user, without a check.

Before the upgrade, make sure that the deployment has a superuser that logs in with a password. This query lists the active superusers. The upgrade removes the status of the rows with `is_remote` true:

```sql
SELECT username, email, is_remote, password NOT LIKE '!%' AS has_password
FROM accounts_user
WHERE is_superuser AND NOT is_service_account AND is_active;
```

If no row has `is_remote` false and `has_password` true, make a local superuser before the upgrade, with `python server/manage.py create_zentral_user --superuser --send-reset <username> <email>`. The new superuser sets a password with the link of the email.


#### 🧨 A superuser has no API token

A superuser skips PBAC: its API token is a credential that no policy bounds, and that needs no second factor. The API refuses the token of a superuser with a 401 error now, and Zentral logs the refusal. A superuser cannot create or update an API token: the pages answer 403, and the profile does not show the buttons. When a user becomes a superuser, in the web console or with `create_zentral_user --superuser`, Zentral deletes the API tokens of the user, with an audit event for each token. `create_zentral_user --superuser` refuses `--with-api-token` and exits with the code 8, and refuses `--role` and exits with the code 9: a role grants a superuser nothing it cannot already do. It also refuses an existing service account, and exits with the code 5.

Use a service account for an automation, with the roles that its work needs — `create_zentral_user --service-account --role "Editor"` makes the account, adds the role and prints its first API token.

The upgrade deletes the API tokens of the superusers, without a check and without an audit event. It removes the superuser status of the remote users first (see above), so the tokens of these users stay. This query lists the tokens that the upgrade deletes:

```sql
SELECT u.username, u.email, t.name, t.created_at, t.expiry
FROM accounts_apitoken t
JOIN accounts_user u ON u.id = t.user_id
WHERE u.is_superuser AND NOT u.is_service_account AND NOT u.is_remote;
```


#### 🧨 The OIDC token issuer API does not write the issuers

`/api/accounts/token_issuers/oidc/` and `/api/accounts/token_issuers/oidc/<uuid:pk>/` answer `GET` only now. A `POST`, a `PUT` or a `DELETE` gives a 405 error, or a 403 error when the token does not have the write permission of the method. An issuer makes API tokens for its service account, and a credential comes from a local session. Before, each API token with the issuer permissions wrote the issuers, and the token of a service account could make an issuer for its own account. A superuser writes the issuers in the web console (see below). The token exchange at `/api/accounts/token_issuers/oidc/<uuid:issuer_id>/auth/` does not change.


#### 🧨 `max_retries` is the number of retries

A `max_retries` or `retries` setting of an HTTP client gives that number of retries now, and `0` gives none. Before, Zentral made one retry more than the setting. This applies to the HTTP, Splunk, Datadog, Panther and Sumo Logic event stores, the HTTP and Slack probe actions, the Jamf API client, the Apps and Books client, and the DigiCert and IDent certificate issuers. With the default `max_retries` of 3, an event store makes 4 attempts instead of 5. The `max_retries` of the HTTP event store and of the IDent certificate issuers accepts `0` now.


#### 🧨 Limits on the requests of the IDent certificate issuers

An MDM enrollment calls an IDent issuer during the web request. Its `request_timeout` defaults to 15 seconds now, like the DigiCert issuers, instead of 30, and accepts at most 30. Its `max_retries` still defaults to 3, and accepts at most 3. Before, both settings had no maximum, so an issuer could hold an enrollment request for minutes. An existing issuer keeps the values that were saved for it, 30 seconds if it used the old default, and an update through the API or Terraform must give values within the limits.


#### 🧨 The OpenID Connect configuration requests do not follow a redirect

Zentral does not follow a redirect when it gets the OpenID Connect configuration of a realm or of an API token issuer now, and a response other than 200 is an error. The `jwks_uri` of the configuration must use https, as the OpenID Connect Discovery specification requires, and so must the `token_endpoint` and the `userinfo_endpoint` that the SSO login calls. The token and the userinfo requests do not follow a redirect either. Before, an https issuer URI could redirect the request to a plain HTTP or internal address, the `jwks_uri` could name any URL, a local `file://` path included, and the authorization code, the client secret and the access token could be sent over plain HTTP. Before the upgrade, make sure that the discovery URL of each OpenID Connect realm, and the issuer URI of each API token issuer, answers 200 with no redirect, and that the endpoints of its configuration use https.


#### 🧨 SCIM accepts only a service account with `Realms::Action::"provisionRealm"`

The SCIM endpoints decide one new action now, `Realms::Action::"provisionRealm"`, on the realm of the URL. Before, they used the realm user and realm group actions of the console, so the token of each user with these actions could write the realm groups, and their roles, without the checks of the console. Zentral refuses the API token of a user with a 403 error, and logs the refusal. The action is in no action group. Only a superuser makes the API tokens and the token issuers of a service account (see below).

The upgrade keeps the SCIM integrations that follow the documentation working. If at least one realm has SCIM enabled, it makes a `SCIM provisioning` role, adds to it each active service account whose legacy permissions are exactly the eight realm user and realm group permissions of the documented SCIM policy (create, update, delete and view), and writes a `SCIM provisioning: <realm name>` policy for each realm with SCIM enabled. See the [SCIM documentation](https://www.zentral.com/docs/zentral/configuration/okta_scim/#the-upgrade-to-provisionrealm).

Before the upgrade, check the roles of the service account that your IdP uses for SCIM. If it has other actions, for example through an Editor role, give it a role with only the documented SCIM policy, and remove it from the other roles. Otherwise, a superuser adds it to the `SCIM provisioning` role after the upgrade, and SCIM is refused until then. If an IdP calls SCIM with the API token of a user, a superuser makes a service account before the upgrade, gives it the documented SCIM policy, and sets its token in the IdP. This query lists the users with an API token. The SCIM requests of their tokens stop after the upgrade:

```sql
SELECT u.username, u.email, t.name, t.created_at
FROM accounts_apitoken t
JOIN accounts_user u ON u.id = t.user_id
WHERE NOT u.is_service_account;
```


#### 🧨 A superuser makes the writes that give access

Until Zentral has a delegated administration, only a superuser, logged in without a realm, writes the users, the service accounts, the roles, the realm groups and their members, the realm group mappings, the role mappings, the API tokens and the OIDC token issuers of a service account, in the web console. A superuser also deletes the API tokens of another user, and neither makes nor updates them. The other users get a 403 error on these pages, and do not see their buttons. Each user still manages their own password and verification devices, and their own API tokens, except a superuser, who has none (see above).

The write actions of these objects are deprecated. They stay in the PBAC schema, so that the policies that name them still save, but they give nothing: for example `Accounts::Action::"createUser"`, `Accounts::Action::"deleteAPIToken"`, `Auth::Action::"updateGroup"` or `Realms::Action::"createRoleMapping"`. Their description in the schema browser says so. Remove them from your policies: a later version removes them, and the delegated administration brings actions of its own. The view actions do not change.

Before, a user with the permission did these operations within a ceiling: they gave only the roles that they had. A comparison of roles does not bound the access. A `forbid` on a role, a policy that names a service account, a policy on the type `ServiceAccount`, and a role given after a token all escape it. So the users who are not superusers ask a superuser to do these operations now. Do not give the superuser status to more users for it: a superuser skips PBAC. The existing tokens, token issuers, roles and mappings do not change.


#### 🧨 Privilege escalation hardening — superusers

Only a superuser can change a superuser, as each user (see above). Nobody deletes a superuser: remove the superuser status first. Only a superuser logged in without a realm can give or remove the superuser status, as before.


#### 🧨 The realm secrets are not in the API

The realms API endpoints do not return the realm secrets anymore: the `bind_password` attribute of `ldap_config`, and the `client_secret` attribute of `openidc_config`. The realm page shows them to a superuser logged in without a realm only, and shows `set` to the other users. A client that reads these attributes from the API must get the secrets from another source. The realms API is read-only: to change a secret, update the realm in the web console.


#### 🧨 Privilege escalation hardening — realms

Only a superuser logged in without a realm can create or change a realm. The `Realms::Action::"createRealm"` and `Realms::Action::"updateRealm"` PBAC actions do not give these pages anymore.


#### 🧨 Privilege escalation hardening — users

The writes of the users and of the service accounts need a superuser logged in without a realm (see above). With a realm login, these pages answer 403. The delete page checks the login before it reads the user now: before, a request without a login got a different answer for an unknown user, for a superuser and for another user.


#### 🧨 Privilege escalation hardening — realm groups

A realm group that has a realm group mapping, a role mapping or a child group cannot be deleted in the console now. Delete its mappings first: each deletion emits its own audit event. A child group gets its parent from SCIM, so change it in the IdP. Before, the deletion of the group removed its mappings with no event, and its child groups lost the roles of the group and of its parents with no event.


#### 🧨 The block and the unblock of an MDM device have their own PBAC actions

`MDM::Action::"updateEnrolledDevice"` does not let a role block or unblock a device anymore. The block and unblock buttons, and the `block/` and `unblock/` API endpoints, use `MDM::Action::"blockEnrolledDevice"` and `MDM::Action::"unblockEnrolledDevice"` now. A policy that grants the `AdminActions` or the `UserActions` group needs no change. A role with the `UserActions` group can block and unblock a device too. A policy that names `updateEnrolledDevice` must also name the two new actions, to keep these operations. The policies that Zentral made from the legacy roles name `updateEnrolledDevice` for each role that had the `mdm.change_enrolleddevice` permission: examine them before the upgrade.


#### 🧨 A `PUT` on a software update enforcement must carry every attribute

A `PUT` on `/api/mdm/software_update_enforcements/<id>/` that omits an attribute gets a 400 now, with "This field is required." for each missing one. Before, an omitted optional attribute, such as `tags`, `delay_days` or `local_time`, kept its stored value. The new `min_device_os_version` and `max_device_os_version` attributes are required too, so a Terraform provider or a goztl that predates them cannot update an enforcement anymore. Upgrade the Terraform provider first, to `0.1.85` or later, then Zentral: the provider sends the two attributes to an older Zentral, which ignores them.


#### 🧨 The `UnlockWithWatch` Setup Assistant pane is removed

Apple removed the `UnlockWithWatch` skip key from its documentation, because it never shipped. The API refuses an Automated Device Enrollment profile with `UnlockWithWatch` in `skip_setup_items` with a 400 now. Remove it from your Terraform configuration and from your API requests before the upgrade. The console removes it from an existing profile when you save the profile.


#### 🧨 The mass tagging API has its own PBAC action, and uses existing tags only

`POST /api/inventory/machines/tags/` uses one action now: `Inventory::Action::"tagAnyMachine"`. Its resource is the tag, of the new `Inventory::Tag` type. A tag is a member of its taxonomy, of the new `Inventory::Taxonomy` type, so `resource in Inventory::Taxonomy::"…"` covers the tags of a taxonomy. The action adds the tag and removes it. A `SET` operation needs it on each tag of its taxonomy. The action is in the `AdminActions` group.

The endpoint does not create tags and taxonomies anymore. Create them first, with `/api/inventory/tags/` and `/api/inventory/taxonomies/`, in the console, or with Terraform. An unknown tag gets a 400, as a tag that the caller cannot use. So does an unknown taxonomy. Before, an `ADD` or a `SET` operation created the missing ones, and a `REMOVE` of an unknown tag did nothing. An `ADD` operation with a `taxonomy` attribute gets a 400 too. So does a `SET` operation with a tag that is not in its taxonomy, for example a tag without taxonomy. Before, the operation gave the tag to the machines, and removed the tags of its taxonomy.

Before, the endpoint needed `createTag`, `createTaxonomy`, `createMachineTag` and `deleteMachineTag`, and it decided them on `System::"any"`. A policy that grants the `AdminActions` group needs no change. A policy that names these four actions for this endpoint must name `tagAnyMachine`. The policies that Zentral made from the legacy roles name the four actions, not the new one: examine them before the upgrade.

A policy scoped to machines, for example with `resource in Inventory::MetaBusinessUnit::"…"`, never limits this endpoint: it can tag a serial number that is not in the inventory. Do not give the action to a role that you keep to some machines.

`createMachineTag` and `deleteMachineTag` take the machine only now, and the `inventory.add_machinetag` and `inventory.delete_machinetag` legacy permissions do not map to them anymore. They still protect the tags page of a machine. If you upgrade from a version before 2026.4, the policies that Zentral makes from the legacy roles do not name these two actions: add them to the roles that had the two permissions.

The tags of a `REMOVE` operation, and the taxonomy of a `SET` operation without names, must exist now. A missing one gets a 400, and the request changes nothing. Before, Zentral ignored it. A refused one gets the same 400, so that the answer does not tell which tags exist. A `SET` operation on a taxonomy without tags gets the same 400: before, it changed nothing and answered 200.


#### 🧨 `createTag` is a typed PBAC action, on the taxonomy of the tag

`Inventory::Action::"createTag"` takes a resource now: the taxonomy of the new tag, or `System::"root"` for a tag without taxonomy. `System::"root"` is a new entity. It means "no container", and no entity is a member of it. The `inventory.add_tag` legacy permission does not map to the action anymore, and gives nothing. `POST /api/inventory/tags/` and the *Create tag* page decide `createTag` on the taxonomy. A taxonomy where the caller cannot create a tag gets the answer of an unknown taxonomy.

A policy that gives `createTag` with no condition on the resource needs no change. The policies that Zentral made from the legacy roles are in this case. If you upgrade from a version before 2026.4, the policies that Zentral makes from the legacy roles do not name `createTag`: add it to the roles that had the `inventory.add_tag` permission. The service account of the Terraform provider creates tags: it needs `createTag` before the upgrade.

A rename of a taxonomy needs `createTag` on the taxonomy with its new name now, in the console and with `PUT /api/inventory/taxonomies/<id>/`. A refused rename is a 403 in the API, and an error on the name in the console. Before, the `inventory.change_taxonomy` permission was sufficient, so a role could rename a taxonomy to a name that its `createTag` policies match, and create tags in it.


#### 🧨 `viewTag`, `updateTag` and `deleteTag` are typed PBAC actions, on the tag

`Inventory::Action::"viewTag"`, `Inventory::Action::"updateTag"` and `Inventory::Action::"deleteTag"` take the tag as their resource now. A tag is a member of its taxonomy, so a policy with `resource in Inventory::Taxonomy::"…"` limits them to the tags of one taxonomy. The `inventory.view_tag`, `inventory.change_tag` and `inventory.delete_tag` legacy permissions do not map to the actions anymore, and give nothing. A move of a tag needs `updateTag` on the tag and `createTag` on the new taxonomy. A rename also needs `updateTag` on the tag with its new name, because a policy can match the name: a refused rename is a 403 in the API, and an error on the name in the console. Before, `updateTag` had no resource, so a role with `createTag` on one taxonomy could take any tag into it.

`GET /api/inventory/tags/` and the *Tags* page show only the tags that the caller can see, and never refuse: a caller without a policy gets an empty list, not a 403. The *Tags* entry of the menu needs a permission of the inventory module. `viewTag` limits these two lists and the detail of a tag only. The forms of the other modules that use tags as a condition still show every tag.

The read of a tag that the caller cannot see, and an update or a delete of a tag that the caller cannot write, get a 404 now, the answer of an unknown tag, in the API and in the console. Before, it was a 403.

A tag that is used cannot be deleted anymore: `DELETE /api/inventory/tags/<id>/` answers 400, and the *Delete tag* page lists the uses and has no control. A tag is used when a machine has it, or when an object names it, for example an enrollment, a Santa rule or an MDM artifact. Before, the delete removed the tag from the machines and from these objects, so a rule that lost an excluded tag applied to more machines. Remove the tag from the machines and from the objects first. Terraform destroys the objects that reference a tag before the tag.

A taxonomy that has tags cannot be deleted anymore: `DELETE /api/inventory/taxonomies/<id>/` answers 400, and the console does not show the control. Before, the delete of the taxonomy deleted its tags, with the `inventory.delete_taxonomy` permission only. Delete the tags first. Terraform already destroys the tags before their taxonomy.

A policy that gives `viewTag`, `updateTag` and `deleteTag` with no condition on the resource needs no change. The policies that Zentral made from the legacy roles are in this case. If you upgrade from a version before 2026.4, the policies that Zentral makes from the legacy roles do not name the three actions: add them to the roles that had the three permissions.


#### 🧨 An object that gives tags to machines later needs `tagAnyMachine`

Some objects hold tags that Zentral gives to machines later: the enrollments of Santa, Osquery, Munki, Monolith, Turbo and MDM, the Osquery queries, the Turbo scripts, the MDM realm group tag mappings and the Google Workspace group tag mappings. Each create and each update of such an object, in the console and with the API, needs `Inventory::Action::"tagAnyMachine"` on each tag that the object has after the save, also when the update does not change the tags. Before, the write action of the object was sufficient, so a role could give a tag through an enrollment or a query that it could not give with the mass tagging API. A tag that the caller cannot give gets the answer of an unknown tag: a 400 with `Invalid pk "…" - object does not exist.` in the API, and a tag that is not in the choices in the console. In the console, a save removes such a tag from the object. The import of a standard Osquery pack makes no tag decision: it is deprecated, and off by default.

A `PUT` on one of these objects must carry its tag attribute now: `tags` in the `secret` of an enrollment and in a group tag mapping, `tag` in a query and in a script. A `PUT` without it gets a 400, with "This field is required." Before, the object kept its stored tags. The Terraform provider and goztl send the attribute in each request, and need no change.

A save of a Jamf tag configuration needs `createTag` on its taxonomy, and `tagAnyMachine` on each tag of the taxonomy. The form shows only the taxonomies that the user can use.

A policy that grants the `AdminActions` group of the inventory, or `GlobalAdminActions`, needs no change. A policy that names the write actions of these objects one by one, for example `Osquery::Action::"createEnrollment"`, must also name `tagAnyMachine`, or its role cannot save an object that has tags. The policies that Zentral made from the legacy roles do not name `tagAnyMachine`: examine them before the upgrade. The service account of the Terraform provider saves enrollments with tags, and can save other objects of this list: give it `tagAnyMachine` before the upgrade.

The objects that exist are not examined at the upgrade. Each one is decided at its next save. Zentral makes no decision when a tag is written on a machine. See [The objects that give tags later](https://www.zentral.com/docs/zentral/apps/inventory/#the-objects-that-give-tags-later) for the operations that need no tag action.


#### 🧨 The Santa ruleset update API uses existing tags only

`POST /api/santa/rulesets/update/` does not create tags anymore. A tag name in the `tags` or the `excluded_tags` of a rule must be the name of a tag that exists. An unknown name gets a 400 with `Unknown tag: …`, and the request changes nothing. Before, the endpoint created each missing tag, without taxonomy, and it did not ask for `createTag`. Create the tags first, with `/api/inventory/tags/`, in the console, or with Terraform. The endpoint is deprecated, and off by default: this change applies only when the `enable_ruleset_update_api` option is `true`.


#### 🧨 The API returns the secrets of a store with `Stores::Action::"viewStoreSecrets"` only

`GET /api/stores/` and `GET /api/stores/<id>/` return the passwords, tokens and keys of the backend of a store only to a principal with the new `Stores::Action::"viewStoreSecrets"` action. Without it, the API returns the SHA-256 hash of each secret, with the `_hash` suffix on its key, as the audit events and the Zentral UI show it. Before, `stores.view_store` was enough, so the roles with the `ViewerActions` or the `UserActions` group read the secrets. The action is in the `AdminActions` groups only, and its resource is the store, of the new `Stores::Store` type. It does not give the read of the store: the API still needs `stores.view_store`. The responses of a create and of an update give back the secrets that the request sent.

A policy that grants the `AdminActions` group needs no change. The service account of the Terraform provider reads the secrets to find a change: give it the action before the upgrade, or each plan shows a change of each `zentral_store`.


#### 🧨 The path of tini in the Docker image

The Docker image installs tini from the Debian packages. Its path is `/usr/bin/tini` now, not `/tini`. If your deployment sets its own entrypoint with `/tini`, change it to `/usr/bin/tini`.


#### 🧨 The first scope field that matches a machine decides for a Santa rule

A Santa rule has three scope fields, each one with an exclusion. Zentral looks at them from the narrowest to the widest – serial numbers, then primary users, then tags – and the first field that matches the machine decides: in the scope field, the rule is in scope, in the exclusion field, it is not. A machine can carry a tag of each field: the exclusion wins. A rule with no scope field is for every machine that its exclusions do not match. The scoped client modes and the scoped path regexes follow the same rule.

Before, every scope field that was set had to match, and an exclusion in any field removed the rule. The documentation said the opposite since 2021. Three kinds of rules change:

* A rule with two scope fields set, for example serial numbers and tags, reaches the union of the two lists now, not the machines in both.
* A rule with a scope field and a wider exclusion, for example serial numbers and excluded tags, keeps the listed machines now, whatever their tags.
* A rule with excluded primary users reaches the machines that report no primary user now. Before, such a machine got no rule with that field set.

Review the rules and the entries that combine two fields before the upgrade: they are the ones whose reach changes.


#### 🧨 One scoped client mode per mode, one scoped path regex per pattern and policy

A Santa configuration has one `Monitor` and one `Lockdown` scoped client mode at most, and one scoped path regex per pattern and policy. Two entries in scope for a machine then always differ on the mode, or on the policy, and the name is not a tiebreak anymore. A leading `^` is removed from a path regex when the entry is saved, so `^/tmp/` and `/tmp/` are one pattern, and a pattern has at most 512 characters. The migration refuses a configuration with two entries of the same mode, or two entries with the same pattern and policy: merge them first.


#### 🧨 The Santa ruleset update API is deprecated, and off by default

`POST /api/santa/rulesets/update/` is deprecated, and a later version removes it. It is off by default now: Zentral does not mount its route, and the URL is unknown (404). To keep it until you move your rulesets to Terraform with `zentral_santa_rule`, set the `enable_ruleset_update_api` option of the `zentral.contrib.santa` app to `true` in `base.json`, before you upgrade. The rulesets and their rules stay, and the rules API and Terraform manage them.


#### 🧨 A Santa ruleset rule is keyed by its target and its policy

A rule whose policy changes in a ruleset is a new rule now, and the old one is deleted, with a `created` and a `deleted` audit event instead of an `updated` one. Two rules on the same target with different policies are accepted in one ruleset, and a conflict with a rule outside the ruleset is per policy. The rule form and the rule API refuse a second rule with the same policy on a target, and any rule on a target that has a voting rule.


#### 🧨 The Santa rules endpoint refuses a PATCH

`/api/santa/rules/<pk>/` answered a `PATCH`. Every other endpoint of the API refuses one,
because Zentral only does full updates and the serializers read every declared field. A
partial body was in fact a 500 on that endpoint, because the rule serializer reads the target
the body did not carry. It gives a `405` now. Use `PUT` and send every attribute.

A test walks the URL configuration and asserts that no endpoint answers a `PATCH`, so the
restriction no longer depends on the base class a view inherits.


#### 🧨 A PUT on a Turbo schedule carries every attribute

`PUT /api/turbo/one_time_jobs/<pk>/` and `PUT /api/turbo/recurring_jobs/<pk>/` refuse a partial
body now: an attribute that is not in the body is a 400. Before, it kept its stored value, and
the checks that read two attributes (the tags and the excluded tags, the serial numbers and the
excluded serial numbers, the window) answered on a value that the caller did not send. Send
every attribute, with `null` or `[]` for an empty one. The Terraform provider already sends all
of them.


#### 🧨 Santa path regexes are anchored

The path regexes of a Santa configuration are combined with the scoped path regexes now, and the combination is anchored at the start of the path. A configuration with no entry gets `^(?:(?:its pattern))`.

Santa adds a `^` to a pattern that does not have one when it reads its state from the disk, so the enforcement after a restart of the agent does not change. But the pattern was a search in the session that received it, and it is a prefix in every session now. **Add a leading `.*` to a pattern that must match a path segment in the middle**, for example `.*/Downloads/`.

Each machine removes its decision caches one time, when it receives the new pattern.

A pattern that Python cannot compile keeps being distributed alone, without the scoped entries, and Zentral logs an error. Some ICU syntax is not Python syntax – `\p{…}`, `\X`, `\R`, `\Q…\E` – so a configuration can have a pattern that works in Santa and cannot be combined. Zentral validates a path regex of a configuration when it changes now, so a new pattern is refused at the form and in the API.

#### 🧨 The Osquery standard pack import is deprecated, and off by default

The import of a standard pack is deprecated, and a later version removes it: `PUT` and `DELETE` on `/api/osquery/packs/<slug>/`, and the pack upload in the web console. It is off by default now: Zentral does not mount the routes of the endpoint and of the upload page, their URLs are unknown (404), and the pack page does not show the upload button. To keep it until you move your packs to Terraform, set the `enable_standard_pack_import` option of the `zentral.contrib.osquery` app to `true` in `base.json`, before you upgrade. The packs, their queries and their pack queries stay, and `/api/osquery/packs/<int:pk>/`, the other Osquery endpoints and Terraform manage them.


#### 🧨 Osquery pack import events

The `osquery_pack_query_update` events are removed. The import of a standard pack publishes a `zentral_audit` event for each pack query it changes, and one for each pack and each query as well. Read those instead: they carry the whole value of the object before and after the change, where the removed event carried a partial difference, and they reach the page of the object.

The `osquery_pack_update` event does not carry the `updates` attribute anymore, for the same reason: the audit event of the pack carries the two values. The response of `PUT /api/osquery/packs/<slug>/` is unchanged and still carries `updates`.

An `osquery_pack_query_update` event reported a change to a pack query and a change to the query it schedules together, with the SQL of the query under the `query` key. These are two audit events now, one for each object.


#### 🧨 Osquery API list endpoints

The list endpoints of the Osquery API answer with a page and not with an array. Read the objects in the `results` attribute, and follow `next` to read the pages that come after the first one. The `limit` and the `offset` query parameters select a page. The default limit is 50, and the maximum limit is 500.


#### 🧨 PATCH on the Osquery API

`PATCH` gives a `405 Method Not Allowed` on the Osquery API. Use `PUT`, and send all the attributes of the object. A `PATCH` did not do a correct partial update: it gave a 500 on the queries and on the enrollments, and it renamed a file category or a pack, because the slug was computed from a name that the request did not contain.


#### 🧨 Osquery query payload in events

The `version` attribute of an Osquery query in an event payload is the version of the query again. It was the minimum Osquery version of the query, which replaced the query version when the query had one. The minimum Osquery version has its own `minimum_osquery_version` attribute now. The query payload also has the `pk`, `name` and `tag` attributes, and the compliance check of the query. This payload is a part of the `osquery_pack_query_update` events.


#### 🧨 Osquery query SQL

Zentral parses the SQL of a query with [sqlglot](https://github.com/tobymao/sqlglot) to find the Osquery tables that the query reads, and refuses a query with SQL that it cannot parse. The web console gives an error for the `sql` field, and the API answers `400` with an error for the `sql` attribute.

An import of a standard Osquery pack fails if one of its queries has SQL that Zentral cannot parse. The errors give the name of every query that does not parse. A pack is imported as a unit, so no query of that pack is created or updated. Correct the SQL and import the pack again.


#### 🧨 PATCH on the Monolith API

`PATCH` gives a `405 Method Not Allowed` on the Monolith catalog, condition, enrollment and manifest enrollment package endpoints. Use `PUT`, and send all the attributes of the object.

#### 🧨 Inventory full export

The full inventory export contains the current snapshot of each machine and source, and the objects that these snapshots reference. A snapshot that a newer snapshot replaced, and an object that only such a snapshot references, are not exported anymore. All the tables of an export are read in one transaction, so they are consistent with each other.

The `zentral_machine_disks_<index>.jsonl` files of the archive are named `zentral_machine_disk_<index>.jsonl` now, like the files of the other link tables.

The export archive has a new name: `full_inventory_export-20260911T100000Z-3f9c1a2b.zip`, and not `full_inventory_export-2026-09-11_10-00-00.zip`. The last part of the name is random, so two exports started in the same second do not have the same name.


#### 🧨 Inventory JMESPath compliance check events

The `inventory_jmespath_check_created`, `inventory_jmespath_check_updated` and `inventory_jmespath_check_deleted` events do not exist anymore. The JMESPath compliance checks publish `zentral_audit` events, like the other objects. A probe or a query on the three event types must use `zentral_audit` with the `inventory.jmespathcheck` model. The events are still linked to the compliance check and to the JMESPath check, so the events page of a check does not change. The `inventory_jmespath_check_status_updated` event does not change.

#### 🧨 Santa enrolled machines metrics

`zentral_santa_enrolled_machines_total` and `zentral_santa_enrolled_machines_sync_total` are replaced by `zentral_santa_enrolled_machines_bucket` and `zentral_santa_enrolled_machines_sync_bucket`, which have an `le` label. The `le="+Inf"` bucket gives the value of the two removed gauges: in a dashboard or an alert, change the metric name and select that bucket. A query that sums the buckets counts each machine seven times.

#### 🧨 Santa compiler rules on team ID and certificate targets

A rule with the `ALLOWLIST_COMPILER` policy is rejected on a target that is not a cdhash, a binary or a signing ID, in the web console, the rule API and the ruleset API. The Santa client only accepts the compiler state on those three rule types. On a team ID or a certificate it drops the rule when it evaluates it, so the rule synchronized cleanly and then left its target with no rule at all, which blocks the target in lockdown mode. The rules already in the database keep their policy, but Zentral rejects each of them at the next write: a ruleset that you post again, a `PUT` on the rule API, a Terraform configuration that you apply again, and a change to any other attribute of the rule in the web console.

#### 🧨 Santa rule updates clear what the body leaves out

`PUT /api/santa/rules/<int:pk>/` writes an empty value for `cel_expr`, `custom_msg`, `custom_url` and the six scope attributes when the body does not carry them. Until now they kept their stored value, and the checks only read the body, so a `PUT` could write a rule that includes and excludes the same serial number, or a rule that keeps a custom message that its new policy does not accept. Those rules were dead: a scope that includes and excludes the same value never matches, and a policy that does not block has no notification to carry the message.

Send the whole rule. `description` is not affected and keeps its stored value, because no check reads it with another attribute. The Terraform provider sends every attribute on each apply, so it is not affected. The web console is not affected either, because its form carries the whole rule.

#### 🧨 Santa block notification button

A voting realm does not add the button by itself any more. You pick the source on the configuration now. Zentral sets the voting portal source on every configuration that has a voting realm with the user portal, so those configurations keep their button. A new configuration starts with the local source.

On the API, a `PUT` carries `event_detail_source`, `event_detail_url` and `event_detail_text` together, or carries none of the three. One of them on its own cannot say what the button has to be, so Zentral answers 400 and names the attributes that are missing. The source decides the rest: `CUSTOM` needs a URL, and the other sources clear the URL. `LOCAL` and `NONE` clear the label too, because they send no button.

`VOTING_PORTAL` needs a voting realm with the user portal. The realm is an attribute of the configuration and not of the button, so a `PUT` that does not name it points at the realm the configuration has. A `PUT` that clears the voting realm of a `VOTING_PORTAL` configuration is a 400. A `PUT` that names none of the four attributes does not change the button.

The web console applies the same rules. Its form carries every attribute, so it never sends a part of the button on its own.

#### 🧨 Santa target IDs migration

The IDs of the Santa targets and of the Santa target counters are 64-bit integers now. The database migration rewrites the `santa_target` table and the nine tables that point to it, `santa_targetcounter` included. These tables are locked until the end of the migration, so the Santa syncs and the Santa pages wait. The time of the migration increases with the number of targets, target counters and machine rules. On a large server, stop the Santa syncs during the upgrade.

The migration fails after 10 seconds if it cannot lock a table, for example during a long target search. Run it again.

#### 🧨 Privilege escalation hardening — task results

A task belongs to the user or the service account that launched it, and `/api/task_result/<task_id>/` and `/api/task_result/<task_id>/download/` answer only for that principal. A superuser reads all of them, as before. Until now the two endpoints only asked for a valid session or API token: any authenticated principal that had a task ID could read the state of that task and download its file, and an export carries everything the principal that launched it was allowed to see. The state endpoint gives the `UNKNOWN` status for the task of a different principal, like it does for a task that does not exist, and the download endpoint gives a `404`. The task list and the task pages of the web console already applied this rule.

A task that a device launched, and a task that Zentral launched before version 2025.11, has no user, so only a superuser can read those. The exports are temporary: launch the export again to get a file that you can download.

#### 🧨 PBAC User action groups

The `UserActions` action groups contain the view actions of the models now. A role with a permit on `Action::"GlobalUserActions"`, or on the `UserActions` group of one namespace, reads the pages and the API endpoints of the models in that scope. Review your policies before you update.

#### 🧨 MDM event object keys

Some MDM events linked an object under a key that did not match the key of the model, so a search found one half of the events only: the `zentral_audit` events of the object always used the model key. `mdm_artifactversion` is `mdm_artifact_version` now, `mdm_enrolleddevice` is `mdm_enrolled_device`, `mdm_enrolleduser` is `mdm_enrolled_user`, `mdm_command` is `mdm_device_command`, and `mdm_depenrollmentsession` is `mdm_dep_enrollment_session`, with the other enrollment sessions. Update a probe or a query that filters on an old key. No backfill is necessary: the stored events keep the old key, and they disappear with the retention of the event store.

#### 🧨 MDM asset event payloads

The `mdm_asset_created` and `mdm_asset_updated` events put the asset in an `asset` object now, like the other apps & books events. The attributes of the asset were at the top level of the payload, so the two events linked no object at all: `get_linked_objects_keys()` reads the asset from the `asset` key. Update a probe or a query that reads `adam_id`, `pricing_param`, `name` or another attribute of the asset at the top level of these two payloads.

#### 🧨 Terraform export removed

The "Download Terraform config" buttons are gone from the Inventory, MDM, Monolith, Munki, Osquery and Santa pages, with the `terraform_export` URLs behind them.

Use a Terraform `import` block with `terraform plan -generate-config-out=<file>` instead. The [Terraform provider](https://registry.terraform.io/providers/zentralopensource/zentral/latest/docs) imports each of its resources, and Terraform writes the configuration from the provider schema.


#### 🧨 SCIM does not activate a local user again, and does not deactivate a superuser

A local user that SCIM deactivates stays deactivated. Before, SCIM could activate the user again, and its password worked again. Only an operator activates the user again, in the database.

An IdP deactivation does not reach a superuser. The users list shows the realm users of each user, and "SCIM inactive" next to a realm user that SCIM deactivated. The page of a user shows the SCIM status of its realm users, and the time of the last SCIM update. A superuser offboards another superuser in Zentral, with the steps in the SSO docs.


#### 🧨 The gunicorn configuration is `server/gunicorn.conf.py`

The gunicorn configuration file moved from `server/server/gunicorn_conf.py` to `server/gunicorn.conf.py`. gunicorn stops at start if its `--config` option gives the old path. Remove the option, and start gunicorn in the `server` directory: gunicorn reads `gunicorn.conf.py` from the directory it starts in. `--chdir` is not sufficient, because gunicorn reads the file before it changes directory. Without the file, the web workers do not send their buffered events when they stop, and the control socket of gunicorn is on.


#### 🧨 The extra links need a relative URL and groups

Zentral gives the access to the tools behind nginx, for example Grafana and Prometheus, with the extra links of its configuration:

- A path that matches no relative `url` of an extra link gets a 403 error, also for a superuser. Zentral does not match an absolute `url`, for example `https://zentral/prometheus/`. Use `/prometheus/`.
- Only a superuser sees and opens an extra link with no `authorized_groups`, or with an empty list. Give groups to each link.
- When more than one link has the same first path element, the user must have a group of each link, to see one of them and to open it.
- The path of a relative `url` and the `X-Original-URI` header can have only letters, digits, `_`, `-` and `/`, with no empty path element. nginx changes the other paths to find the location. Zentral refuses a header with another character, for example a query, and shows a link with another character in its path to nobody. Zentral also shows a link with no `url` to nobody.

nginx must send the prefix of the protected location in the `X-Original-URI` header, not `$request_uri`. With `$request_uri`, most requests get a 403 error. In `conf/start/docker/nginx/conf.d/zentral.conf`, each protected location sets `$zentral_extra_link_uri` to its prefix. A nested location must set it too.


#### 🧨 A custom app registers its PBAC actions during the startup

A custom app must register its PBAC actions and resource types in its `pbac` module. A registration after the startup raises an error now, because the Cedar schema would not contain it. An action on the resource types of another app can use the new `register_action_deferred()`. A deployment without custom apps needs no change.


### Bug fixes

An MDM device can act only for itself now. Zentral found the device, the user and the command of an MDM request with the `UDID`, `EnrollmentID`, `UserID` and `CommandUUID` that the device sent, and did not always compare them with the enrollment session of its certificate. So an enrolled device could take the place of another device, get its bootstrap token or its FileVault recovery key, and answer its commands. Zentral refuses these requests now, and the `mdm_request` event gives the reason. This also stops a Mac that received a copy of the MDM identity of another Mac: it must enroll again.

The UDID and the serial number of a new user enrollment are `UE-` and its `EnrollmentID` now. Apple does not give the UDID and the serial number of the device in a user enrollment, so Zentral used the `EnrollmentID` for both. A device could send the serial number of another machine and get its tags on it, or send the UDID of a Mac that was not enrolled yet and act for this Mac after its enrollment. The devices that are already enrolled keep their UDID and their serial number.

The web requests do not use the read-only database (`POSTGRES_RO_HOST`) anymore. It inherited `ATOMIC_REQUESTS` from the default database, so each request opened a transaction on it and checked its connection with a query, although only the inventory exports read from it. While the read replica was unavailable — a reboot, a maintenance, a failure — every request waited, the health check included, and the whole web tier stopped answering. Behind an RDS Proxy, a request could wait up to the borrow timeout of the proxy. The inventory exports still read from the read-only database, in their own transactions.

The SCIM user and group lists use the `startIndex` and `count` parameters now, and `itemsPerPage` gives the number of resources in the page. Before, a list always gave the first 100 resources.

A SCIM creation sets the full name of the realm user from `displayName` now, like an update. Before, a creation used only `name.formatted`. Okta does not send it, so a realm user that Okta created had no full name until its next update. If a request has `displayName` and `name.formatted`, `displayName` sets the full name now. Before, `name.formatted` set it on an update. With the default Entra ID mappings, `name.formatted` is the given name and the surname, so the full name changed with the attributes in each update.

The SCIM endpoints accept an email without `type` now, and give it the `work` type. Before, the request failed with a 400 error.

SCIM does not write the username and the email of a local user, and does not update a superuser, now. SCIM updated each Zentral user that had the email or the username of the realm user: the username, the email and the active status, local users and superusers included. The password reset goes to the email, so a principal with the SCIM realm user permissions could take a local account. A SCIM write that gives an active remote user the email or the username of another Zentral user fails with a 409 error now, and not with a 500 error. A SCIM write that deactivates a remote user deactivates it, and does not write the conflicting email or username.

Only the user, or a superuser with a local session, changes the username and the email of a local user now. These two attributes are credentials: a realm login finds the user with them, and the password reset goes to the email. A user with the permission to change the users could change them on another account, and then log in to it.

An encoded path, or a path with `.` or `..`, does not skip the `authorized_groups` of an extra link now. nginx found the location with the decoded path, but sent the raw path to Zentral. So `/%67rafana/` opened Grafana to each logged-in user.

An extra link with a string as `authorized_groups`, and not a list, is for the superusers only now. Zentral compared the names of the groups of the user with the characters of the string.

Zentral keeps the time of the last SCIM write of each realm user now, and finds the SCIM realm users with it. The user portal refuses a realm user that SCIM deactivated, also when the IdP sent the user without an external ID. Before, Zentral found the SCIM realm users with the external ID only, and an inactive SCIM user without one could use the user portal. The `scim_managed` label of the `zentral_realm_users` metric uses the same rule. The upgrade sets the time for each realm user with an external ID. The other SCIM realm users get it at their next SCIM write.

A deactivated user has no access now. A realm login refuses the user, an open realm session stops at the next request, and each PBAC decision refuses the user, a superuser included. Before, the realm login of a deactivated user succeeded and applied the role mappings, a realm session stayed open after the deactivation, and the decisions of the typed PBAC actions did not check the status of the user.

Fixed `create_zentral_user` with `--api-token-expiry`. The command gave the date to the API token as a string, and failed after it saved the user and the token: the token creation had no `zentral_audit` event, and the command did not print the token, so nobody had it. A date without a time zone is in UTC, a date with a time zone offset is converted to UTC, a time zone name that the command does not know stops the command, and a date in the past stops the command when it creates a token now.

The OpenSearch event store signs its requests with the access key and secret configured in aws_auth now. It read them under the wrong names and used them in the wrong branch, so it always fell back to the default AWS credential chain, and a store configured with an access key gave no sign that the key was unused.

The task that pushes an updated DEP profile to Apple Business Manager belongs to the user who saved the enrollment now. It was the only task that a user launched with no record of the user, so it was not in the task list of that user, and only a superuser saw its result.

A retried task does not write an error to the logs about its user record anymore. Celery publishes a retry with the same task ID, Zentral tried to write the record a second time, and the unique constraint refused it.

The task list of the web console reads the user of each task together with the tasks now. It made one more query for each row of the page, and a superuser sees the tasks of all the users.

The notifier sets a connect timeout, a socket timeout and a health check interval on its Redis client now. Without the timeouts the socket stays in blocking mode: a Redis server that stops answering and does not close the connection, a managed Redis during a failover for example, blocked a notification for ever in the middle of a web request. The health check interval covers the listener thread, which reads only, and which stayed silent for ever on the same connection because a read that times out there does not give an error. The listener sends a periodic PING now, and the write that fails is what makes the notifier reconnect. Zentral applies configuration changes on the probes, the event stores and the Monolith repositories again after this failure, and not only after a restart.

The OpenID Connect requests of the SSO login and of the API token issuers, and the challenge request of the Microsoft CA certificate issuers, have a 10 second timeout and one retry now, and send the Zentral user agent. They do not wait for a `Retry-After` header, and a 429 or a 5xx response after the retry is handled as before: the SSO login skips the userinfo claims, for example. The DigiCert and IDent certificate issuers, which an MDM enrollment calls, do not wait for a `Retry-After` header either. The request that gets the keys of an identity provider has a 10 second timeout too, instead of 30 seconds. Without a timeout, an identity provider or a CA server that did not answer kept a web worker busy with no limit. The token exchange of an API token issuer answers 400 when it cannot get the OpenID Connect configuration, and not 500. The SSO login shows its error page, with a 503 status, when the identity provider does not answer the discovery or the token request, and not a 500 error.

The event store cache expires after 300 seconds now. A notifier notification was the only thing that made an instance load it again, so an instance that did not get one kept the store configuration it read when it started, and sent events to a store an operator had already changed. The Cedar policies cache had this protection, the store cache did not.

The probe caches expire after 300 seconds now. A notifier notification was the only thing that made an instance load them again, so an instance that did not get one matched events against the probes it read when it started. Some probe views are built from another view. Such a view follows the version of the view it is built from, and not an age of its own, so 300 seconds is the delay for all of them.

The ClickHouse event store keeps the timestamps of the event metadata and payload as strings now. ClickHouse stored a string that looks like a date as a `Date` or a `DateTime`, and the event pages showed it in another format: `2026-11-01T10:00:00.123456` became `2026-11-01T10:00:00.123456000Z`, a time in UTC although it had no time zone. The events stored before the update keep the old types until the TTL removes them.

Fixed the ClickHouse event store, that refused a heartbeat event from a request without a `User-Agent` header. The machine heartbeats use the user agent as a key, and the key had no value. The store worker tried the batch again and again, and each try wrote the events of the batch again. The request metadata of an event always has a user agent now, an empty string when the request has none.

Fixed the MDM heartbeats of the requests that Zentral refused before it authenticated the device. The event of such a request was a heartbeat, and the machine with the serial number that the device sent looked recently seen. These events keep the serial number, but they do not have the `heartbeat` tag now: an `mdm_request` event has this tag only when the device is authenticated. In phase 3 of an OTA enrollment, when the serial number of the payload is not the serial number of the device certificate, the event has the serial number of the certificate.

A store worker verifies the configuration of its store every 300 seconds now. Before, only a notifier notification made the worker apply a change, and the notifier does not guarantee delivery. A worker that did not receive the notification kept the event filters and the credentials from its start, and an operator had to restart it. The worker now stops when it finds a change to its store, and starts again with the configuration in the database.

Fixed the enrich worker that restarted again and again on an event with a machine serial number that is not a string. The worker stopped on the event, and the queue sent the same event again until it expired. Zentral ignores such a serial number now, and the Munki, Osquery and Santa enrollment endpoints reject it with a 400 error.

Zentral does not use the HMAC algorithms that an OpenID Connect issuer advertises anymore. It verifies an ID token with a key from the issuer JWKS, and the HMAC algorithms use the client secret. An ID token signed with one of them gives an invalid token error now, and not a 500 error.

The SSO login of an OpenID Connect realm without a client secret sends `code_challenge_method=S256` now. Since PKCE was added, it sent the value `('S256',)`. RFC 7636 §4.4.1 requires an identity provider to answer `invalid_request` to a method that it does not support. The SSO login of each OpenID Connect realm also sends a `nonce` now, and refuses an ID token that does not carry it, as OpenID Connect Core 1.0 §3.1.3.7 requires. A realm with a client secret uses no PKCE, so before, nothing tied the ID token to the login that the browser started: this is the authorization code injection of RFC 9700 §4.5. A login that started before the upgrade has no nonce and fails: start it again. The login uses the claims of the userinfo endpoint only when their `sub` is the `sub` of the ID token, as OpenID Connect Core 1.0 §5.3.2 requires. Before, a userinfo response could replace each claim of the ID token, `sub` included. A userinfo response that is not a JSON object, a signed JWT for example, is skipped too, and does not make the login fail anymore.

The Santa sync, Munki, Osquery, Jamf and Workspace ONE endpoints limit the size of a compressed request body after decompression now, to the `DATA_UPLOAD_MAX_MEMORY_SIZE` that Django applies to the body as it is received. There was no limit: a small compressed body could take a large amount of memory in a web worker, and the Munki, Osquery, Jamf and Workspace ONE endpoints also read a gzip body without the limit on the received size. The Santa sync endpoints read the body only after they find the enrolled machine or, for a preflight that enrolls a machine, the enrollment secret: a client with an unknown secret gets a `403` response before the body is decompressed. The body of a preflight is limited to 8 KiB. A body that is too large gets a `413` response, a body that cannot be decompressed gets a `400` response instead of a `500` error, and a `Content-Encoding` that the endpoint does not accept gets a `415` response. Before, the Santa sync and Osquery endpoints ignored a `Content-Encoding` that they did not know. A compressed Osquery log request contains a maximum of `logger_tls_max_lines` lines, 1024 by default, and each line can be up to 1 MiB. If the Osquery log requests of a fleet are larger than the limit after decompression, increase `DATA_UPLOAD_MAX_MEMORY_SIZE`, or decrease `logger_tls_max_lines` in the Osquery configuration.

The API endpoints that download a file do not answer 406 anymore when the `Accept` header does not name JSON. A client that sent the type of the file, for example `Accept: text/plain` for the Osquery PowerShell script, was refused before its API token was checked, because the API only renders JSON. These endpoints ignore the `Accept` header now: the file keeps its own content type, and the other answers, errors included, are JSON. This covers the enrollment packages, scripts, plists and configuration profiles of Osquery, Munki, Santa, Monolith and Turbo, and the task result file download.

Fixed the `zentral_audit` events of the Santa enrollments and the Santa enrolled machines, which were not linked to the object they report. A model that declares the parents of an object replaced the link to the object itself, and the events of that object did not reach its page. A model keeps control of its own key when it declares one, because the MDM commands are linked by UUID and not by primary key.

Fixed the version of an Osquery query in the events published when a user changed the query from the web console. The version was a database expression, and not a number.

Fixed the `zentral_audit` event published when a user increases the version of an enrollment. The enrollment payload had no version, so the event showed the same value before and after the change. The payload has the `version` and `updated_at` attributes now, for the Monolith, Munki, Osquery, Santa and Turbo enrollments.

Fixed the version of a Munki script check that increased on every API update: the excluded tags were compared with the included tags. A new version makes every machine in scope run the check again.

Fixed the Santa machines reported out of sync when a rule of the current sync session replaced a rule they already had. The ledger keeps the rule the client confirmed until it confirms the replacement, and a lost session returns to it.

Fixed a Santa rule added and removed during the same sync session: a lost session recorded it as held by the machine. The machine then stayed out of sync until a clean sync.

The Santa sync operations of a machine are serialized on its enrolled machine row lock now. A rule download that Santa retried could overlap the initial request and skip a batch of rules. A rule download also uses the sync session of a concurrent preflight.

Fixed the Santa preflight that overwrote what another request committed on the same enrolled machine: it saved every column of the row it read. Only the attributes the client reports are written now.

Fixed the 500 error when a user saves a Santa configuration with client certificate authentication on a server with no mTLS FQDN. The form put its error on a field removed from the configuration, and Django refuses an error on a field that does not exist.

The Santa target search filters the files on the search text before it groups them now. It grouped all the files that Santa reported first, and the database wrote them to temporary files for each search. The database continues a search that the user leaves, so some searches in a row could keep the database busy.

Fixed the counters of a Santa target in the target search and in the target export: a target with a state in more than one configuration had its blocked, collected and executed counts multiplied by its number of states. The sort on these counts used the wrong values too.

Fixed the Santa event uploads, which used one target ID for each target they reported, also for a target that already existed. There are at most 2147483647 target IDs, and the event uploads fail when no ID is left. An event upload uses an ID only for a new target now. The IDs already used are not given back.

The inventory history cleanup deletes in bounded batches now. One unbounded statement for each table could delete millions of rows in one transaction, and keep the database at its maximum capacity for the full run. Each batch is a transaction, and a batch that gives an integrity error is retried alone.

Fixed the Jamf API requests that failed with a `401` error after the bearer token expired. Zentral asked for a new token 5 minutes after the end of the token, and not 5 minutes before, so it did not update the machines during these 5 minutes. When the Jamf server closes the connection of a token request, Zentral sends the request one more time now.

The Jamf bearer token request has a timeout of 15 seconds now, like the other Jamf API requests. Before, a Jamf server that did not answer this request stopped the event preprocessing worker, with no time limit.

Fixed the Jamf mobile devices that Zentral did not update after the first import. Zentral read a mobile device from Jamf the first time it saw its serial number, and then only when the device entered or left a smart group, so its OS version and its name could stay old. Zentral reads the device from Jamf each time the device sends its inventory now, with the `MobileDeviceInventoryCompleted` webhook of Jamf Pro 10.47 and later. Click *Setup webhooks* on the page of each Jamf instance to add the webhook.

Fixed the iPads imported from Jamf, which had the iOS platform. Jamf gives iOS as the OS of an iPad, and Zentral used this name. An iPad with OS version 13.1 or later has the iPadOS platform now. The iPads change platform at their next update from Jamf: add iPadOS to the compliance checks and to the probe filters that select the iPads with the iOS platform.

The MDM DEP and OTA enrollment endpoints refuse a request body over the `DATA_UPLOAD_MAX_MEMORY_SIZE` limit now, with a `400` response. They read the body from the request stream, without the limit, and only the reverse proxy limited its size. They read the body before they verify its signature, so a client without credentials could make a web worker keep a large body in memory.

Fixed the MDM devices list that moved devices between its pages: it sorted on the last seen timestamp, which is null until a device checks in. The sort includes the primary key now.

Fixed nine MDM API list endpoints that ignored the `ordering` query parameter: the enrolled devices one and the eight artifact ones. The queries had no `ORDER BY`, so a client that read the pages could miss rows and get others two times. The seven endpoints of an artifact version order on the artifact version timestamps now. Each endpoint also orders on the primary key.

Fixed an MDM blueprint that serialized its artifacts in a different order on each update of the same data. The artifacts of a blueprint, the artifacts an artifact requires and the artifacts a declaration references were read without an order. That order was the installation sequence of the devices, and the order of their declaration items. The required and the referenced artifacts are sorted by name now, and a blueprint keeps the order in which its artifacts were added.

The file of a deleted MDM data asset is removed from the storage now. Every version that was deleted, alone or with its artifact, kept its file in the storage.

Fixed an MDM data asset API update that was rejected when it kept the same file, or when it used the file of another version of the artifact. The check that the file is different from the latest version is for a new version only now. An update of only a platform, a shard or a tag, for example from the `zentral_mdm_data_asset` Terraform resource, compared the asset with itself.

Fixed an MDM declaration API update that was rejected when it kept the same payload, or when it used the payload of another version of the artifact. The check that the payload is different from the latest version is for a new version only now. An update of only a platform, a shard or a tag, for example from the `zentral_mdm_declaration` Terraform resource, failed with "The latest declaration of this artifact has the same Payload".

The MDM data asset API accepts only XML property lists now, like the upload form. A binary property list was accepted, then stored and given to the devices as `text/xml`. An upload that used this is rejected now.

A malformed base 64 source on the MDM profile and provisioning profile API endpoints gives a 400 now, and not a 500.

The MDM data asset and enterprise app APIs give a generic message when they cannot download the file now, like the package API already did. The message of an error from S3 can contain the bucket, the key, the region or the state of the credentials. Zentral writes it to its logs instead. The messages about the file extension, the URI scheme and the hash are unchanged.

Fixed an MDM software update enforcement in latest mode that took a device out of management when it had no update to enforce. The `tokens` and `declaration-items` check-ins and `/connect` gave a 500, and the device stopped receiving all of its declarations. A device above the *Maximum target OS version* was enough to cause it, and so was a deployment that never synchronized the Apple software lookup service. Zentral leaves the configuration out of the declarations it serves now, and writes a log message.

Fixed the MDM software update enforcements in latest mode and the available software updates on macOS and iOS 27: Zentral read the software update device ID only from the `DeviceInformation` response, and Apple removed it from this response in version 27. A latest enforcement did not send its declaration to these devices, and the device page showed no available updates. The DDM status reports also give the ID now, and a `DeviceInformation` response without it does not clear it.

An MDM status report without the OS version or the client capabilities does not write a warning anymore. A partial report carries an item only when it changes, so most reports do not carry them. Zentral also updates each part of the OS version only from a report that carries it: a report with only a new extra version, for example `(a)`, updates it, and a report without the extra version keeps it. The status report stores the supplemental build version only when it is not the build version, like the device information command. Before, each full status report after a device information update changed the value, and Zentral sent a notification to the device.

Malformed MDM client capabilities do not take a device out of management anymore. The lookup of the supported status items failed on a type, and the `tokens` and `declaration-items` check-ins and `/connect` gave a 500. The status subscriptions use the items that all the clients support now, and Zentral writes a warning.

An MDM re-enrollment completes on the token update of the device now. The re-enrollment profile carries the payload identifier of the profile it replaces, so the device updates its MDM payload and sends no authenticate. Zentral waited for that authenticate: the session stayed in the started state, the check-in gave a 500 with no event on each token update, and the certificate expiry date that starts the next re-enrollment was never written, so the device re-enrolled every four hours. A token update writes that date now. An authenticate on a session that is already authenticated is still refused, with a 400 and an event that carries the status of the session, and not a 500.

An MDM token update that has no `UserShortName` does not give a 500 anymore. Apple makes the key optional, but the short name of an enrolled user is not nullable. The check-in writes the column only when the payload carries the key now, and a new user gets an empty short name.

A new MDM enrollment of a known device keeps its DEP enrollment, user enrollment, user approved enrollment and supervised attributes now. The purge of the previous enrollment set them to null, until the device acknowledged the device information and the security info commands of the new enrollment.

Zentral sends fewer and fewer notifications to an MDM device or user that never connected after its enrollment, and one a day at the end. Before, it sent one every 30 seconds, without an end. The first five minutes after the enrollment do not change.

An `mdm_device_notification` event has the meta business unit of the enrollment in its linked objects now, when the inventory has no meta business unit for the device. This is the case before the first inventory of the device, or after the device is archived.

The MDM software update enforcement API rejects a null delay in days or local time when a maximum target OS version is set. A latest enforcement needs both fields to calculate the target date of its declaration. If you omit them, the defaults of 14 days and 09:30 apply, as before.

A DEP enrollment with a maximum required OS version does not ask a device to install an update at or above that version anymore. Zentral read the maximum only to decide to look for an update, then asked the device to install the most recent update available for it. It selects the most recent update below the maximum now, as the enrollment page shows.

The task that assigns the default enrollment of a DEP virtual server does not retry anymore when Apple throttles an assignment. Celery keeps a task with a countdown in the memory of a worker, and its message stays unacknowledged in the broker. With the SQS broker, the queue makes the message visible again after the visibility timeout, and a second worker receives a copy of it. Each copy runs the task and publishes a retry of its own. One throttled device was enough to put tens of thousands of messages in the celery queue, and the other tasks waited behind them. The task stops now. Its result gives the number of throttled devices, and the logs name each one. The `sync_dep_devices` command, which is the cron entry point of the synchronization, assigns the devices that are left.

Fixed the Apps and Books licenses of a device that needs more than 25 apps from one location. Apple rejects a request with more than 25 apps, and Zentral sent all of them in one request, so the device never got a license for them. Zentral splits the requests with the limits that Apple gives now, and reads these limits again every 5 minutes.

Fixed the Apps and Books license assignment to the devices of DEP virtual servers. A device in two of the selected servers was two times in the same request. Apple rejects such a request, and no device of the request got a license. The devices removed from a server also got a license. Zentral sends each device of the servers one time now, and does not send the removed devices.

Fixed the Apps and Books requests sent with the previous server token after a user uploads a new one. A running process kept the token it read first, and Apple rejected its requests until the process restarted. When Apple rejects the token, Zentral reads the token of the location again, and sends the request one more time only if the token changed. The logs show the error number that Apple returns, for example 9621 for an expired token.

Fixed the Apps and Books free apps added to a location. Since October 2026, Apple gives the free apps an unlimited number of licenses, and sends an `UNLIMITED_ASSET` notification when a free app is added to or removed from a location. Zentral did not subscribe to this notification, so a new free app was in Zentral only after the next sync of the location. Zentral now subscribes to the notification types it handles and to all the types that the Apple service configuration lists. For an `UNLIMITED_ASSET` notification, Zentral syncs the assets of the notification and emits an `mdm_unlimited_asset_notification` event for each app. When Apple no longer lists an asset of the notification, Zentral sets the counts of its location asset to 0 and deletes its device assignments. The location asset is kept, because the store apps use it. The sync of a location does the same for the assets that Apple no longer lists, so a lost notification is caught up. A notification of another type, for example the `TEST_NOTIFICATION` that Apple sends when the client configuration changes, emits an `mdm_apps_books_notification` event with the notification. The sync of a location checks the client configuration at Apple, and updates it when the notification types, the notification URL or the notification token are not the ones of Zentral, so the existing locations subscribe at their next sync. The location form reads the Apple service configuration when a server token is uploaded, and shows the error "Could not get service configuration" when Apple does not answer. The form does not wait for the `Retry-After` delay of a `429` or a `503` error. The console shows `unlimited` for the available and total counts of these apps, instead of 2147483647, and they do not open an availability incident.

An MDM check-in does not send a request to Apple to get the Apps and Books request limits anymore. The background tasks get the limits and keep them for all the processes, and a check-in uses the limits that Apple documents until a task gets them. Before, a check-in waited as long as Apple asked when Apple refused the request with a `429` or a `503` error.

Fixed the scope of a Monolith sub manifest package that uses the *Default Installs* key. Zentral put the package in the `default_installs` of every machine, and ignored the excluded tags and the shards. A machine out of scope kept a self-serve entry that can install the package later, with no request from the user. The web console form also removed the excluded tags and the shards from a package that uses the *Managed Updates* key.

A rebuilt Monolith enrollment package keeps its file name now, on a storage that does not overwrite files. When an orphan file used the name, the storage saved the package under a name with a random suffix. Zentral deletes the orphan file before it saves the package.

The Osquery enrollment package finds the `osqueryd` binary at installation time now, and writes its path in the launch daemon. It looks at the standard location, `/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd`, then at the location of the Fleet orbit agent, `/opt/orbit/bin/osqueryd/macos-app/stable/osquery.app/Contents/MacOS/osqueryd`, then at the `/usr/local/bin/osqueryd` symbolic link. Before, the launch daemon always started `/usr/local/bin/osqueryd`, and the package made that symbolic link only for the standard location. On a machine with osquery in a different place, the installation reported no error and the daemon did not start. The installation stops with an error now if it finds no `osqueryd` and the package includes none.

Munki installs the Osquery enrollment package again when `osqueryd` moves, and when the `pro.zentral.osqueryd` launch daemon is not present or does not run. The postinstall script writes the path that it found in `/usr/local/zentral/osquery/enrollment.plist`, and the installcheck script of the pkginfo compares it with the path on the machine. The installcheck script makes these tests only if it finds an `osqueryd`, because the installation stops without one.

Munki installs the Osquery enrollment package on a machine that has the Turbo agent now. The installcheck script of every enrollment package stopped the installation if `/opt/zentral/lib/Turbo.app` was present. Only the Munki enrollment package makes this test now, because the Turbo agent runs the Zentral preflight and the postflight itself.

Fixed the Osquery file carving archive task, which stopped after it saved the archive: it read the archive URL from a method that the model did not have anymore. The `osquery_file_carving` event with the `archive` action was never posted. The event has the URL of the archive download page of the console again. The sessions that have an archive from before the fix get no event: the task does not build an archive again. The task also deletes its temporary file when it cannot read a block or save the archive now.

The `rebuild_manifest_enrollment_packages` command takes a `--manifest` option with one or more manifest IDs now, to rebuild the enrollment packages of a part of the manifests only. It also takes a `--new-version` option, which increases the version of each enrollment package that it rebuilds, and gives it a new filename. The enrollment versions do not change with it, so the machines that are up to date do not install the packages again.

Fixed the links of the Santa cdhash event store redirect, which had the Signing ID target type. The view sends the user back to the events page of the target when the store gives no event URL. It sent them to the Signing ID events page instead, with a cdhash identifier that this page cannot find. The events the view read were the correct ones.

The `sync_monolith_repositories` command uses one transaction for each repository now, and releases the lock of a repository at the end of its own synchronization. With one transaction for all of them, a database error stopped the command and rolled back the repositories already synchronized, and a failed synchronization kept its partial changes.

The Turbo results endpoint records the run of an entry that it sets aside now. It discards the outcome of an entry that it cannot use — a wire kind that contradicts the job, for example — and it discarded the run with it. `last_result_at` on the per-machine row is what stops the configuration endpoint from serving a one-time job again, so a one-time job with results that the server always set aside ran again after every configuration refresh. There was no end to this, because `not_after` is optional. The server discards only the outcome now. The `turbo_request` event of the endpoint also carries a `skipped_counts` map, because an entry that the server sets aside makes no `turbo_result` event.

A machine whose serial number holds a character that Cedar cannot read is authorized now. The machine resource used the raw serial number, so a serial with a quote, a control character or an invisible space made an entity reference that Cedar refused to parse. The request was denied before Cedar read a policy, and the machine could not be tagged. A policy that named such a machine could not be saved either. The resource uses the url safe serial number now, the form that the machine URL and the links to it already use. A serial number that needs no encoding does not change, which covers every Apple serial number. A policy that names a machine whose serial number does need encoding must use the new id, which you can read in the URL of the machine page.

An anonymous request to a page of the web console goes to the login page before the view runs now. Some views looked up an object of the URL before they checked the user, so an anonymous client could find which objects exist from the answer, a 404 error or a redirect to the login page, and could cause 500 errors with a malformed URL. A middleware checks each view that requires a user, and answers as the view does for an anonymous request. The public, API and agent endpoints are not changed.

The MDM check-in, the OTA enrollment and the DEP web enrollment endpoints refuse a malformed request with a 4xx error now, and not with a 500 error. A signature with no signer, with a signer that matches no certificate, or with a signer that is identified by its subject key identifier, is refused as a signature that is not valid. Before, the first one was read as a verified signature with no certificate, and the other two gave an error. The DEP web enrollment custom views and profile answer 404 to a request without an enrollment in the session.

Fixed the payload and declaration identifiers when `api.fqdn` has a port: Zentral reversed the port with the host name, and `mdm.example.test:8443` gave identifiers starting with `test:8443.example.mdm`. The port is left out now. A deployment without a port in `api.fqdn` keeps the same identifiers. A deployment with a port gets new ones: the devices replace the declarations at the next synchronization, but a profile installed before the update is not replaced or removed by Zentral anymore, and has to be removed from the device.


## 2026.5


### Features


#### Core

The pages launching a background task report its outcome now, instead of reloading as if nothing had happened.

The messages are stuck to the top of the page, so a task launched from a button far down a page still reports where it can be seen.

The remaining background tasks are attributed to the user who started them, so they show up in their task list.

The PBAC policy sets are parsed once and cached.

The linked compliance check and job ids are exposed on the API serializers.

#### Inventory

The macOS app instances carry the Apple code signing information now — team id, executable path, cdhash, entitlements and the two signing times — on the machine page, in the full JSON export and in the per-machine CSV one.

Reworked the machine macOS app instances list into a collapsible detail view.

Committing a machine snapshot tree makes far fewer queries: the subtrees are prefetched in bulk instead of being looked up once per occurrence.

#### MDM

Recovery password configurations can schedule a password rotation after each reveal of the password, like DEP enrollments already do for the auto admin password.

FileVault configurations can schedule a PRK rotation after each reveal of the PRK.

Synchronizing a DEP virtual server with Apple Business Manager now posts a `dep_device_change` event for every device it changed, with the previous and the new value of the record, like an audit event.

The command creations, the device blocking, the artifact, blueprint artifact and enrollment changes, the push certificate, DEP token and Apps and Books location changes, and the DEP virtual server connection are audited now. No key material reaches the events.

Assigning an enrollment profile to a DEP device via the API posts an audit event, like the web interface already did.

The APNs notifications an operator asks for carry the request context, so an operator poke can be told from one Zentral decided on by itself.

A queued command is verified again just before it is delivered, since the device state can change while it waits.

The default DEP enrollment is assigned in a background task, chunked, and the assigned devices are read back from Apple instead of being guessed.

The DEP requests are sized from the limits the account detail advertises.

New `refresh_apps_books_asset_metadata` management command, for the assets created without their metadata.

The enrollment used is reported in the enrollment request events, and in the re-enrollment ones. The DEP and user enrollment payloads gain the realm, and the DEP one the enrollment secret.

#### Monolith

Repository syncs now run in the background. Repositories that need more than the request timeout to sync are supported, and concurrent syncs of the same repository are prevented.

#### Munki

The Munki enrollment package is skipped when the Turbo agent is installed.

A machine polling `job_details` without ever completing a run is not invisible server side anymore.

#### Osquery

The identical records of a status log upload are collapsed into one event carrying a `count`, and the number of events one upload can produce is bounded.

#### Santa

The rules of a sync are only recorded once the client confirms them in its postflight. A sync the client never confirms is settled during the next preflight, and its rules are sent again.

One request less per rule download: the last batch does not need to be acknowledged anymore.

New `santa_postflight` event, reporting what the client confirmed. Heartbeat, like the preflight event.

The preflight event reports the sync session, the result of the rule comparison and the reason for a clean sync.

The configuration is reported in every Santa event that has one, and links the event to it.

New `zentral_santa_enrolled_machines_sync_total` and `zentral_santa_active_machines_bucket` metrics.

The result of the last rule comparison and the sync stage timestamps are displayed on the machine page.

#### Turbo

New module for Turbo, the MDM-deployed Zentral agent running scripts and mSCP compliance checks on the macOS devices.

Recurring and one-time job schedules on a job anchor, with a per-machine result ledger.

Management UI and API for the configurations, enrollments, scripts, mSCP checks and jobs, the agent protocol endpoints, the script and mSCP compliance checks, and the agent request and result events.


### Backward incompatibilities


#### 🧨 API endpoint PATCH

The audited API endpoints answer a `PATCH` with a `405`. Zentral only does full updates — several serializers assume every declared field is present, which a partial update breaks. Use `PUT`.

#### 🧨 Event payload datetimes and UUIDs

The datetimes and UUIDs that were not serialized at their source reached the stores that dump the event themselves (ClickHouse, Splunk, Panther, …) wrapped in a `{"__type__": …, "__value__": …}` envelope, where Elasticsearch and OpenSearch got the plain string. They are ISO 8601 and UUID strings everywhere now. Queries and probes reading the two envelope subpaths need to be updated.

#### 🧨 Preprocess worker upgrade order

The raw events over 16KB are compressed now, and a preprocess worker still on the previous release drops the ones it receives. Restart the preprocess workers before the web workers.

#### 🧨 MDM API endpoint pagination

The API endpoints for the ACME issuer, SCEP issuer, FileVault configuration, recovery password configuration, software update enforcement, OTA enrollment, blueprint, blueprint artifact, location, location asset and push certificate lists are paginated now. Remember to upgrade the Terraform Provider.

#### 🧨 MDM DEP token audit event payload

The DEP token audit events do not carry the `has_expired` and `expires_soon` booleans anymore. They were computed when the event was serialized, and never refreshed afterwards, so a stored event kept reporting the state of the token at the time it was written. Use the `access_token_expiry` timestamp, which is still in the payload, and compare it with the event `created_at`. Probes keyed on the two removed fields need to be updated.

#### 🧨 MDM DEP virtual server device sync task result

In the result of `/api/mdm/dep/virtual_servers/<int:pk>/sync_devices/`, `operations` gains `unchanged` and `marked_deleted`, `updated` only counts the devices whose record changed, and a `status` of `SUCCESS` or `SKIPPED` is added. Read `created + updated + unchanged` for the number of devices Apple reported.

#### 🧨 MDM DEP device profile assignment time

`profile_assign_time` stays null until a synchronization brings back the value Apple recorded. It used to be set to Zentral's clock as soon as Apple answered, which is a different value.

#### 🧨 Monolith repository sync API endpoint

`/api/monolith/repositories/<int:pk>/sync/` launches a background task instead of syncing the repository during the request. It responds with `201` and a `task_id`/`task_result_url` pair, in place of the `200 {"status": 0}` and `500 {"status": 1, "error": "…"}` responses it used to return. Poll `task_result_url` to know the outcome of the sync.

#### 🧨 Osquery status log events

The identical records of a status log upload are collapsed into one event carrying a `count`. Sum `count` instead of counting the events to get the number of lines the clients sent.

#### 🧨 Privilege escalation hardening — OIDC API token issuers

An issuer mints API tokens for its service account, so adding or changing one now requires the requester to hold every role of that account — otherwise the permission was a way around the rule that a non-superuser cannot grant a role they don't hold. Viewing and deleting issuers are unaffected. A service account a PBAC policy names directly — `ServiceAccount::"<pk>"`, active or not — is superuser-only; move those grants to a role to delegate it again.

#### 🧨 Privilege escalation hardening — service account API tokens

Creating or updating a service account's API token now requires the requester to hold every role of that account, like the issuers above. Deleting a token is unaffected, and so are your own tokens.

#### 🧨 OIDC API token issuer CEL condition required

An issuer without a CEL condition accepted every identity token its provider signed for the configured audience. The condition is mandatory now, and an existing issuer without one is refused at exchange time. Set one — `claims.sub == "…"` is the usual shape — on every issuer before upgrading, or its clients stop getting tokens.


### Bug fixes


The `Authorization` header, the cookies and the MDM signature are not written to the JSON logs anymore. Django logs the request on every 4xx it reports, so a `401` on a public endpoint wrote the credential the client just failed to authenticate with to stdout.

Fixed the loss of the raw events too big for the queue: a machine snapshot tree carrying a full app inventory was rejected, and took the events it was batched with down with it. They are compressed with zstd, and the SQS batches are split by size.

Fixed multiple races under threaded workers: the probe cache deadlock, the JMESPath compliance check cache, the MDM certificate issuer cache, the Apps and Books client cache, the event producer initialization and the event queue shutdown.

The database connections are health checked and capped with a connect timeout, and recycled by every preprocessor on a recoverable error. A connection dropped by a pooler used to fail every following check-in until the worker was restarted.

Fixed the ClickHouse JSON columns deserialization: the payload paths without a sub column were displayed as raw bytes.

Fixed several machine snapshot commit failures: duplicated subtrees, concurrent version races, serialized datetimes, string `last_seen` values, empty JSON values, an in-band `mt_hash` key and certificates with non-canonical extensions.

A machine snapshot tree that cannot be committed because of a data error is dropped with a log line, instead of crashing the preprocess worker on every redelivery.

A committed object whose hash does not match is rolled back, instead of being left behind in a table where the hash is the identity.

Fixed a 500 error on bulk machine tag changes made through the API with an expiring token.

Fixed the MDM DDM declaration fetches answered with a `400` when the scope of the target changed between the token response and the fetch.

Fixed the MDM DDM status report 500s when a device reports the same artifact version under two server tokens.

Fixed the MDM `awaiting_configuration` lifecycle for the DEP enrollments awaiting the device configuration, and purge the DDM sync state with the rest of the state.

The MDM managed and enterprise app install polling backs off exponentially. It used to give up after a couple of minutes, leaving the target artifact awaiting confirmation forever.

The Apps and Books asset metadata is looked up in the storefront of the location, and not in the US one, so the assets that are not sold there get a name, a bundle id and an icon.

An MDM device blocked through the API is notified, like the web interface already did, so it is released immediately instead of at its next check-in.

The escrowed key is collected sooner when an MDM FileVault rotation does not return one.

The MDM DEP web enrollment shows an error page when the Setup Assistant issues the navigation without the device info header.

An MDM DEP synchronization does not wait on the advisory lock anymore: it reports `SKIPPED` instead of parking a worker and an open transaction for ten minutes.

`updated_at` is bumped when an MDM DEP device is written in bulk, so a client paging the API on it does not miss what a synchronization changed.

The `full_sync` parameter of the MDM DEP virtual server sync endpoint had no effect.

Monolith repository syncs launched via the API now refresh the caches, like the ones launched in the UI already did.

Fixed the Munki active machines and installed pkginfos metrics: they were built on a timestamp that moved on any write, so forcing a full sync on a long dead machine dropped it into the youngest bucket. Both follow the last postflight now.

The compliance check id of an osquery query is cleared in the response to the request that disabled it.

Fixed the Santa clean syncs, performed as normal syncs by the clients from 2024.6 on: the sync type of the preflight response was sent lowercase. Expect the machines asking for one to rebuild their rule database after the upgrade.

Fixed the Santa rule ledger being dropped during a clean sync for the machines that kept all their rules.

Fixed the Santa rule comparison: the counts missing from a preflight request are reset, the client transitive rules are not counted as synced binary rules, and a clean sync is not forced on the machines that simply have no rule.

Fixed the Santa sync incidents: an unknown severity broke the event pipeline, every clean sync opened one, the incident of a re-enrolled machine could never be closed, and an enrollment could close the incident of a machine with another serial number.

The result of the Santa rule comparison is recorded on every preflight, and not only on the configurations with a sync incident severity.

A Santa sync incident is updated when the severity is raised on the configuration while a machine is out of sync.

Santa ballot events link every configuration their votes name, and not only the last one.

The Santa preflight response falls back to a stable non matching path regex when a configuration has none. A fresh random one was sent on every full sync, and the clients flush all their decision caches whenever a path regex changes, twice per sync in this case.

`santactl doctor` does not report a broken sync connection on a healthy server anymore.


## 2026.4


### Features

#### Core

New Policy-Based Access Control (PBAC): role permissions are now expressed as Cedar policies.

Upgraded to Python 3.14 — expect some performance improvements.

#### Inventory

Added facet search for tags on the machine list — multiple tag filters now compose with AND.

#### MDM

New Package artifact to distribute installer packages, served directly by Zentral, manageable via the API.

Queued device commands can now be deleted via the API and in the UI before they are sent to the device.

Schema updates based on the 2026 Seed 1 Apple device management release.

Added `zentral_mdm_target_artifacts_bucket` metrics.

Added a Beta enrollment tokens section on the DEP virtual server detail page that fetches the organization's AppleSeed for IT tokens from Apple.

#### Munki

New public endpoint to fetch the enrollment information, authenticated with the enrollment secret.

The script check name was added to the job details payload.

### Backward incompatibilities

#### 🧨 Legacy role permissions replaced by PBAC policies

Permissions cannot be managed on the roles anymore, neither in the UI nor via the API. Use PBAC policies instead.

#### 🧨 API format suffix routes removed

The optional `.json` format suffix routes were dropped from the API endpoints.

#### 🧨 Business unit tags removed

Tags cannot be applied to all the machines in a business unit anymore.

#### 🧨 Monolith catalogs API endpoint pagination

The API endpoint for the monolith catalog list is paginated now. Remember to upgrade the Terraform Provider.

#### 🧨 Privilege escalation hardening

Granting the superuser status and managing the PBAC policies now require a superuser logged in with a local session.

Non-superusers can only grant a user or service account a role they belong to themselves. Removing existing memberships is unaffected.

#### 🧨 Inventory export tags column

The "Tags" column in the inventory export now matches the UI badges via `str(tag)` — taxonomied tags appear as `taxonomy: name` (e.g. `env: prod`) instead of the plain `name` (or `mbu/name`) the previous export emitted.

### Bug fixes

Replaced slow Santa `zentral_santa_targets_*`  metrics with `zentral_santa_target_states` metrics.

Fix MDM tagging issue when multiple enrollment sessions exist on the same device, some authenticated, some unauthenticated.

Fixed a shutdown hang in the AWS SNS/SQS workers.

Fixed a threading issue in the Jamf event preprocessor.

Fixed the Munki postflight duplicated app instance issue.

Fixed the Munki report sorting when mixing naive and aware datetimes.

Fixed the osquery CPU count collection in the system info.

Orphaned Google Workspace machine tags are now removed when the user leaves all mapped groups.

Multiple fixes in the ClickHouse event store event fetch.

Fixed the XLSX inventory export crashing when a worksheet name (e.g. a tag, app or compliance check name) contained characters Excel forbids in sheet names (`[]:*?/\`).

## 2026.3

### Features

#### Osquery

Filter out status logs with INFO severity level.

#### Santa

Added support for the file access events.

### Bug fixes

Fixed potential SCIM machine tagging conflict.

Fixed S3 Munki repository PkgsInfo iteration when using a prefix. This only affected repositories without catalogs.

Fixed Windows network interface info collection via osquery.

## 2026.2

### Features

#### Core

Add detail & list read-only views for probe actions.

Add optional CEL transformation to the HTTP Post action backend.

Better copy-to-clipboard handling for secrets.

Add OIDC API token issuer to exchange signed JWTs for short-lived API tokens.

#### Inventory

Remove tag name length constraint.

#### MDM

The current device lock PIN for the MDM enrolled devices is now stored and can be retrieved in the UI.

Add Provisioning Profile artifacts

HTML templates of enrollment custom view can now be downloaded in the detail view of the enrollment custom view.

MDM enrolled devices can now be filtered by the short name of the referenced user in the api
and the email of the realm user used in the responding enrollment session.

The MDM enrolled device API endpoints now include the realm user details when the latest enrollment session was authenticated.

#### Monolith

New fallback catalog aggregation if no catalog is provided in S3 bucket.

#### Santa

Support for the [custom_url](https://northpole.dev/features/binary-authorization/#rule-dictionary-format).

### Backward incompatibilities

#### 🧨 MDM artifacts API endpoints pagination

The API endpoints for the MDM artifacts are paginated now.

#### 🧨 Legacy inventory clients removed

Legacy inventory clients for Filewave, Sal, Watchman were removed.

### Bug fixes

The API token expiry in the events metadata was not serialized to and deserialized from an ISO 8601 string.

The missing Windows builds were added to better detect and display Windows 11 versions.

## 2026.1

### Features

#### Core

New API token format with fixed prefix `ztlX_` and checksum.

API tokens can have a name and an expiry now. Multiple API tokens can be created for a given user or service account.

New S3 Parquet event store (write only).

Better batch processing for AWS queues.

#### MDM

New `distribute_tls_chain` option (defaults to `true`) in the MDM app config to control the inclusion of the configured TLS chain in the MDM enrollment payloads.

New API endpoints to manage the MDM DEP enrollments and the custom pages.

Schema updates based on the v26.2 apple device management release.

#### Monolith

More Audit Events for the monolith module resources.

#### Google Workspace

New authentication via GCP service accounts for the Google Workspace module. Easier to configure when Zentral is deployed in private GCP accounts.

### Bug fixes

Fixed DEP device sync issues when same device is moved between two DEP virtual servers.

New lock to avoid concurrent DEP device syncs.

Configuration Profile reported without Payload UUID can now be saved in the inventory.

MDM Artifact detail pages are not slow anymore when multiple versions are deployed to 10000s of devices.

Fixed mass-tagging API error in `SET` operations.

## 2025.12

### Features

Add FileVault & encryption statuses to inventory disk table.

Add disks to inventory full export.

Google Workspace connection with group tag mappings.

ClickHouse store for admin console use (beta).

### Bug fixes

Fixed slow MDM Artifact deletion check.

Fixed slow MDM APNS device and user notification queries.

Fixed `managed_updates` filtering in the Monolith sub manifests.

### Backward incompatibilities

#### 🧨 macOS inventory disk information

The query to collect macOS disk information with Osquery has changed. The logical volumes (OS, Data) with their respective mount points and FileVault statuses are included now instead of the "physical" disk information.

## 2025.11

### Features

#### Core

JSON HTTP 500 responses for API and SCIM views.

#### Inventory

Add network interfaces to full export.

#### MDM

On-the-fly device apps & books license assignments work now also with raw `com.apple.configuration.app.managed` declarations when a default apps & books location is set in the blueprint.

Background task for mass-assignment of apps & books licenses.

Better apps & books locations & location assets read-only API.

Add StoreApp API.

Add blueprint option to distribute the legacy profiles via DDM.

Add Digicert - Trust Lifecycle Manager SCEP issuer backend. Support for dynamic enrollment codes.

#### Osquery

Preserve Osquery inventory result time.

#### Core

Add mechanism to link background tasks to users.

Add user and API token CRUD audit events.

### Bug fixes

Fix DDM status report response code. It should be `200`.

## 2025.10

### Features

#### MDM

Add Certificate Assets to manage the [`com.apple.asset.credential.scep`](https://github.com/apple/device-management/blob/8d9958d9b54239344e7190e17ddb559416b017e3/declarative/declarations/assets/credential.scep.yaml) and [`com.apple.asset.credential.acme`](https://github.com/apple/device-management/blob/8d9958d9b54239344e7190e17ddb559416b017e3/declarative/declarations/assets/credential.acme.yaml) DDM assets, with their respective credentials. Certificate Assets can be used for example to issue Okta device certificates via SCEP, with dynamic challenges.

Add auto admin unique passwords for ADE. This is similare to Windows LAPS.

Add last IP address to enrolled device & user records.

Return users in enrolled device API responses.

Update Apple [declaration definitions](https://github.com/apple/device-management/tree/8d9958d9b54239344e7190e17ddb559416b017e3/declarative/declarations) and [skipkeys](https://github.com/apple/device-management/blob/8d9958d9b54239344e7190e17ddb559416b017e3/other/skipkeys.yaml).

#### Core

Better background task status tracking (`PENDING`, `STARTED`).

### Bug fixes

Fix DEP enrollment update view timeout when the corresponding profile is assigned to 10000s of devices in ABM.

### Backward incompatibilities

#### 🧨 MDM auto admin password

The option to set the same auto admin password during ADE has been removed. Passwords are unique for each device now.

## 2025.9

### Features

#### Osquery

Add excluded tags when linking a pack to a configuration.

#### MDM

Add ACME and SCEP issuers. Hardware bound ACME certificates with device attestations will be used when the device and the CA are compatible. SCEP must be configured as the fallback mechanism.

Add API endpoint to send custom commands to enrolled devices.

### Bug fixes

Fix MDM realm group tagging during enrollment with multiple groups pointing to the same tag.

Fix update machine tags API when referencing an existing taxonomy tag without its taxonomy.

Fix MDM slow blueprint deletion check.

### Backward incompatibilities

#### 🧨 MDM enrolled devices API

This API endpoint is now paginated.

#### 🧨 MDM SCEP configs replaced by SCEP issuers

SCEP configurations have been replaced by SCEP issuers. The migration will take care of this but do not forget to update your Terraform provider.

## 2025.8

### Features (some, not all…)

#### MDM

Support for custom DDM declarations.

Support for DDM software updates, with automatic enforcement of the latest OS versions.

Support for enforced software update to the latest OS versions during ADE.

Available software updates from the official Apple JSON feed and the Software Update Product ID.

Filevault configuration during Setup Assistant with automatic PRK escrow, rotation and database encryption.

Automatic recovery lock and firmware password management, with key rotation and database encryption.

Automatic device tagging based on ADE authentication and IdP SCIM group memberships.

VPP apps with automatic app device assignments.

Support for more manual MDM commands and custom MDM commands.

Variable substitution in MDM InstallApplication command config.

Support for the MDM header signature authentication scheme.

#### APIs / Terraform

Much improved API coverage, many more [Terraform provider](https://registry.terraform.io/providers/zentralopensource/zentral/latest) resources.

Better Terraform exports.

#### Identity provider

Add SCIM provisioning.

Add Realm user support for up to two custom attributes.

Add Realm group mapping claim separator.

#### Munki

Add Munki _Script Checks_. Those are Zentral compliance checks based on shell scripts, run by the Munki agent. They contribute to the reported health of the machines in the Zentral inventory, like the Inventory and Osquery based Zentral compliance checks.

Support for multiple Munki repositories, and virtual repositories with direct package upload.

Support for the Munki `default_installs` key.

Remove Munki install probes.

#### Santa

Support for the [Santa CEL policies](https://northpole.dev/features/binary-authorization#cel).

Support for the [Santa Signing ID rules](https://northpole.dev/features/binary-authorization#signingid).

Support for the [Santa CDHASH rules](https://northpole.dev/features/binary-authorization#cdhash).

Support for the `SyncExtraHeaders` configuration key and implementation of the authentication via `Zentral-Authorization` header.

Exception portal.

#### Inventory

Jamf extensions attribute to principal user mapping.

Microsoft Intune inventory sync.

#### Events

New Zentral Audit events to track configuration changes.

New `zentral.core.stores.backends.snowflake` store backend for [Snowflake](https://www.snowflake.com/).

New `zentral.core.stores.backends.panther` store backend for [Panther](https://panther.com/)

New `zentral.core.stores.backends.clickhouse` store backend for [ClickHouse](https://clickhouse.com/)

#### One more thing…

Release of the new UI.

### Backward incompatibilities

#### 🧨 Event queues

Remove `filter_policies` from the AWS SNS/SQS queues. All events will be delivered to the queues and filtered in the workers.

#### 🧨 Event stores

Event stores are managed in the database now. You can still pre-configure them in `base.json` with the new provisioning functionality.

Removed the `excluded_event_types` and `included_event_types` options. Use the `excluded_event_filters` and `included_event_filters` options instead.

Removed the Syslog, Humio, and Azure Log Analytics event store backends.

#### 🧨 Probes refactoring

The different probe models have been removed. Only event probes are supported now. The Munki install probes were the last ones still available, and they can be easily replaced by event probes.

#### 🧨 Probe actions refactoring

Probe actions are not managed in `base.json` anymore, and a lot of action backends have been removed because they were not used. We have kept `http_post` and `slack_incoming_webhook`. Actions will have to be re-created via the API and added to the probes.

#### 🧨 MDM Profiles *NOT* managed via DDM anymore

The DDM implementation of the legacy profile declarations is not robust enough at the moment. Network disruptions might leave the device in an indesirable state that can only be fixed with a reboot. This is not good enough, especially during the MDM enrollment. We have decided to switch back to the InstallProfile command until this is fixed by Apple.

#### 🧨 Santa bundle rules removed

Zentral doesn't support rules with a Bundle as target anymore. A migration will translated those rules into Binary rules.

#### 🧨 Santa agent authentication

The Santa agent is now authenticated with an extra `Zentral-Authorization` header that must contain the enrollment secret. The older endpoints are still active, but they are deprecated and will be removed in the near future.

#### 🧨 dependency on Redis

Redis is now required. It can be used as cache and background task backend, and replaces Memcached.

#### 🧨 updated monolith configuration

The Monolith repository is not configured in `base.json` anymore. Multiple Monolith repositories can be managed using the API or the GUI.

#### 🧨 updated `/api/inventory/machines/tags/` API endpoint

To add more flexibility, the payload for this API endpoint has changed. Please refer to [the documentation](https://docs.zentral.io/en/latest/apps/inventory/#apiinventorymachinestags).

#### 🧨 new URLs for Monolith

The Monolith URLs used by the Munki agent are now prefixed with `public/` by default. Configuration profiles (use the enrollment bump version button to force new ones) are including those new URLs, but agents currently deployed will keep using the legacy URLs until they are reconfigured. To mount the legacy endpoints required by those agents, set the optional configuration key `mount_legacy_public_endpoints` to `true` in the `zentral.contrib.monolith` app section of the `base.json` configuration in your deployments.

#### 🧨 new URLs for Munki

The Munki URLs used by the Munki agent are now prefixed with `public/` by default. Enrollment packages (use the enrollment bump version button to force new ones) are including those new URLs, but agents currently deployed will keep using the legacy URLs until they are reconfigured. To mount the legacy endpoints required by those agents, set the optional configuration key `mount_legacy_public_endpoints` to `true` in the `zentral.contrib.munki` app section of the `base.json` configuration in your deployments.

#### 🧨 `nagios` and `simplemdm` legacy apps removed

Please contact us if you are using one of those apps!

#### 🧨 new URLs for the Realms authentication

The Realms URLs used for authentication are now prefixed with `public/` by default. To mount the legacy endpoints required by existing SSO configurations, set the option key `mount_legacy_public_endpoints` to `true` in the `realms` app section of the `base.json` configuration in your deployments.

#### 🧨 munki/monolith manifest names are unique now

The monolith manifest names can be used as identifiers now. If you have multiple manifests with the same name in Zentral, the database migration cannot be applied. Please make sure the names are unique before upgrading.

#### 🧨 new URLs for Osquery

The Osquery URLs used by the Osquery agent are now prefixed with `public/` by default. Enrollment packages (use the enrollment bump version button to force new ones) are including those new URLs, but agents currently deployed will keep using the legacy URLs until they are reconfigured. To mount the legacy endpoints required by those agents, set the optional configuration key `mount_legacy_public_endpoints` to `true` in the `zentral.contrib.osquery` app section of the `base.json` configuration in your deployments.

#### 🧨 new URLs for Santa

As Osquery, the Santa URLs used by Santa agent are also affected with `public/` prefix by default for syncing and enrollment configuration. To mount the legacy endpoints required by those agents, set the optional configuration key `mount_legacy_public_endpoints` to `true` in the `zentral.contrib.santa` app section of the `base.json` configuration in your deployments.

#### 🧨 Filebeat module removed

Extra logs can still be shipped to Zentral, but Zentral doesn't need to manage the Filebeat enrollments.

#### 🧨 Santa event serialization

The `signing_chain` of the santa events is now flattened into the `signing_cert_0`, `signing_cert_1`, `signing_cert_2` keys by default. Set the `flatten_events_signing_chain` option in the app settings to `false` to keep using the legacy serialization.

## 2022.2 (August 13, 2022)

**IMPORTANT:** The License has changed! Most of the code stays under the Apache license, but some modules, like the SAML authentication, or the Splunk event store are licensed under a new source available license, and require a subscription when used in production.

### Features (some, not all…)

New `zentral.core.stores.backends.opensearch` store backend to solve the connection issues with OpenSearch instances.

Automatically managed out of sync incidents for the santa enrolled machines.

API tokens are hashed before being stored in the database.

Managed MDM payload renewal.

Flexible MDM payload SCEP configuration.

Extra API endpoints used by the new [terraform provider](https://github.com/zentralopensource/terraform-provider-zentral).

Docker images upgraded to python3.10 bullseye.

Add [sumo logic](https://www.sumologic.com/) event store.

### Backward incompatibilities

#### 🧨 AWS auth for elasticsearch

The AWS authentication for elasticsearch has been removed. It is only available for the `zentral.core.stores.backends.opensearch` store backend.

#### 🧨 elasticsearch-py version 8.3.1

The newer elasticsearch clients will refuse to connect to an OpenSearch instance. Use the new `zentral.core.stores.backends.opensearch` store backend instead.

#### 🧨 Elasticearch 8.3.2

The elasticsearch version in the docker compose configuration has been upgraded to 8.3.2. If you have an existing deployment, you need to first upgrade to the lastest 7.X version (7.15.2 ATM), before upgrading to this version.

#### 🧨 PostgreSQL 14

The PostgreSQL version in the docker compose configuration has been upgraded to 14. If you have an existing deployment, you need to first backup your DB and reimport it after the upgrade.

#### 🧨 Probe feeds are not pulled anymore

The URL field of the probe feeds has been removed. To update a feed, you need
to use the API and push it.

#### 🧨 Santa configuration changes

The Zentral Santa configuration doesn't keep track anymore of the configuration keys that can only be set in a configuration profile. If you rely on Zentral to keep track of your Santa configuration profiles, do not forget to download them before applying the DB migrations.

The support for the Santa agent pre v1.14 has been dropped.

## 2022.1 (May 16, 2022)

### Features (some, not all…)

Add Santa team ID rules.

Multiple Elasticsearch indices/aliases for event lifecycle management.

Add event routing keys. Use routing keys for the event stores.

Refactor Puppet inventory souce.

Add Workspace ONE inventory source.

Add iOS and Android apps to inventory.

Upgrade to Django 3.2 LTS.

Replace U2F by WebAuthN for 2FA.

Add API endpoints for Munki, Osquery, and Santa enrollements.

Add shards in Monolith/Munki PkgInfos and Submanifests.

Add last seen filter to inventory machine list

Add inventory (JMESPath) and Osquery compliance checks

Collect AWS EC2 information in inventory.

Collect macOS profiles & payloads in inventory.

New incident architecture. Add incidents for Munki reinstalls and failed installs.

Bulk store worker on GCP Pub/Sub.

Add Santa metrics and targets views.

Add event linked objects search.

Splunk can be used as admin console store.

Shards for Santa Allow unknown and Upload all events options

Munki managed installs collection and metrics

Monolith managed installs collection and metrics

mdmcerts management commannd for the MDM vendor and push certificates

Secret engines can be used to encrypt the secrets stored in the database.

### Backward incompatibilities

#### 🧨 Python compatibility change

Zentral support for python 3.6 dropped. Zentral supports python 3.7, 3.8, 3.9, and 3.10.

#### 🧨 GCP Pub/Sub subscription filters removed

They could not be updated, and are not compatible with the event routing keys.

#### 💣 Puppet integration

The Puppet module has been refactored, and PuppetDB instances must be configured in the setup section.

#### ⚠️  event filters for event stores

`excluded_event_types` and `included_event_types` are deprecated. They have been replaced by `excluded_event_filters` and `included_event_filters` respectively.

## 2021.2 (October 1, 2021)

### Features

The Osquery module has been completely overhauled. Better dedicated Osquery models replace the legacy Osquery probes.

The MDM module has been completely overhauled. There is a new Blueprint system, with a feedback mechanism to make sure artifacts have been installed on the endpoints. A first implementation of the declarative MDM protocol is also included.

The stores were updated (Datadog, Splunk), and the dependency on Elasticsearch for the UI is progressively being removed. Extra fingerprinting is put in place in the event pipeline, to be able to filter the events without relying on the full indexing of the event objects.

### Improvements

AWS SNS/SQS queues speedup (multithreading, subscription filters, …).

Bulk or concurrent storage of events works with the compatible queues/stores.

### Backward incompatibilities

#### 🧨 Major Osquery migration

Legacy Osquery probe queries will be migrated, but **make sure you have backups** before upgrading!

You will have to manually review and update the Osquery configurations after the upgrade, to re-enable the scheduled queries.

Older distributed query results will not be deleted from the event stores, but you will not be able to fetch them from the Zentral UI.

Older file carving archives will not be deleted from the Django storage, but you will not be able to fetch them from the Zentral UI.

#### 🧨 Major MDM migration

The MDM configuration will have to be manually imported in the new MDM system.

#### Probe events & stores

See [#186](https://github.com/zentralopensource/zentral/pull/186)

The probes matching an event are now serialized in that event. Inactive probes cannot be used anymore to look at past events, because the stored events do not contain a reference to these probes.

## 2021.1 (February 26, 2021)

### Features

The Santa module has been completely overhauled.

 * Implementation of the [Bundle info/events](https://santa.readthedocs.io/en/latest/details/events/#bundle-events) part of the Santa sync
 * ALLOWLIST_COMPILER rules
 * API endpoint to [apply sets of rules](https://zentral.readthedocs.io/en/latest/apps/santa/#apisantarulesetsupdate) to one or many Santa configurations
 * API endpoint to [ingest the `santactl fileinfo` JSON output](https://zentral.readthedocs.io/en/latest/apps/santa/apisantaingestfileinfo) to populate the sha256 and apps in Zentral

### Backward incompatibilities

Rules are **not managed in the Probes anymore**. They are managed under each *Configuration* in the Santa Setup.

If you upgrade from a previous Zentral release, please, make a backup! The existing rules in the Santa probes will be automatically migrated to each existing Zentral Santa *Configuration*. You need to carefully review them afterwards.

You can read more about it in the [updated documentation](https://zentral.readthedocs.io/en/latest/apps/santa/).
