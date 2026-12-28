---
title: MDM
weight: 200
---

Zentral can be used as MDM server for Apple devices.

## Zentral configuration

To activate the MDM module, you need to add a `zentral.contrib.mdm` section to the `apps` section in `base.json`.

If Zentral is served with a TLS certificate signed with a public CA (like Let's encrypt), set `distribute_tls_chain` to `false` to no include the CA chain in the MDM enrollment payloads.

### SCEP CA issuer chain

Zentral needs the SCEP CA issuer certificate chain in PEM form in the `scep_ca_fullchain` key of the `zentral.contrib.mdm` section. Zentral uses this chain to authenticate the OTA enrollments. Zentral also uses this chain to verify the issuer of the certificate that signs the payload of a request with a signature header (see [mTLS proxy](#mtls-proxy)). It is possible to use the `{{ file:PATH_TO_PEM_CHAIN }}` substitution to load the chain from a file on disk.

### mTLS proxy

Zentral is expecting the client certificate in PEM form in the `X-SSL-Client-Cert` header, and the client certificate subject DN in the `X-SSL-Client-S-DN` header. If this is not possible, you can set `mtls_proxy` to `false` in the `zentral.contrib.mdm` section. In that case, the Apple devices will be configured to add a header containing the payload signature in each HTTP request. See the [Apple documentation](https://developer.apple.com/documentation/devicemanagement/implementing_device_management/managing_certificates_for_mdm_servers_and_devices#3677960). This adds approximately 2KB of data to each message.

Zentral verifies that the SCEP CA issuer chain in `scep_ca_fullchain` issued the certificate that signs the payload. If the verification fails, Zentral rejects the request. Zentral accepts a request with a signature header also when `mtls_proxy` is `true`. Thus, devices that use the signature header can continue to connect while you move a deployment to mTLS.

### `status_report_retention_days`

**OPTIONAL**

Number of days (integer) of [DDM status reports](#ddm-status-reports) to keep. Defaults to `30`.

## Variable substitution

It is possible to use variable substitution to customize [configuration profiles](https://developer.apple.com/documentation/devicemanagement/configuring_multiple_devices_using_profiles) and application configurations (see [InstallApplication](https://developer.apple.com/documentation/devicemanagement/installapplicationcommand/command/configuration) and [InstallEnterpriseApplication](https://developer.apple.com/documentation/devicemanagement/installenterpriseapplicationcommand/command/configuration) MDM commands) with device or user attributes. The following variables are available:

|Name|Description|
|---|---|
|`$ENROLLED_DEVICE.UDID`|UDID of the enrolled device|
|`$ENROLLED_DEVICE.SERIAL_NUMBER`|Serial number of the enrolled device|
|`$ENROLLED_USER.LONG_NAME`|Long name of the user reported by the MDM|
|`$ENROLLED_USER.SHORT_NAME`|Short name of the user reported by the MDM|
|`$REALM_USER.USERNAME`|Username of the realm user|
|`$REALM_USER.DEVICE_USERNAME`|Device username (first part of the username split on `@`, with `.` removed) of the realm user|
|`$REALM_USER.EMAIL_PREFIX`|first part of the email split on `@` of the realm user|
|`$REALM_USER.EMAIL`|email of the realm user|
|`$REALM_USER.FIRST_NAME`|first name of the realm user|
|`$REALM_USER.LAST_NAME`|last name of the realm user|
|`$REALM_USER.FULL_NAME`|full name of the realm user|
|`$REALM_USER.CUSTOM_ATTR_1`|first custom attribute of the realm user|
|`$REALM_USER.CUSTOM_ATTR_2`|second custom attribute of the realm user|

NB: the realm user variables are only available when a realm authentication is configured in the enrollment.

## Push certificates

To be able to send notifications to the devices, Zentral requires a push certificate (also known as an APNS certificate). You have two options to obtain this:

* Use our signed Certificate Signing Request (CSR): Since Zentral is an approved vendor, you can directly use our provided signed CSR in Zentral Cloud (SaaS) instances.

* Generate your own MDM vendor certificate: An Apple [Developer Enterprise Account](https://developer.apple.com/programs/enterprise/) with the ability to generate MDM CSRs is required. You can then use this vendor certificate to sign an APNS certificate request. The `mdmcerts` Zentral management command can be used to help with this process.


### Configure Apple Push Notification Service (APNS)

To configure the Apple Push Notification Service (APNS) for Zentral Cloud, follow these steps.

* From the sidebar or three-line menu in the top-right corner, navigate to the Zentral *MDM > Overview > Push certificates* section.
* Click the `Zentral Cloud` link under the Name column to go to the certificate detail page.
* In the top right corner, click the 'down-arrow' button to download a signed CSR `push_certificate_1_signed_csr.b64` file.
* Sign in to the [Apple Push Certificate Portal](https://identity.apple.com).
* On the "Get Started" page, click the "Create a Certificate" green shiny button
* Click the checkbox to the left of the "I have read and agree to these terms and conditions." text and click the Accept button
* On the "Create a Push Certificate" page, optionally enter a note, click the "Choose File" button and navigate to the `push_certificate_1_signed_csr.b64` signed certificate request file, and then click the "Upload" button.
* On the "Confirmation" page, click the "Download" button.
* Return to the Zentral *MDM > Overview > Push certificates > Zentral Cloud* certificate detail page.
* From the top right corner, click the "Upload Push Certificate" "up-arrow" button to go to the upload page
* Click the "Choose File" button and navigate to the "MDM_ Zentral Pro Services GmbH & Co. KG_Certificate.pem" certificate and click the Open button in the filepicker.
• Click the green Save button.

As you can now see the certificate details filled in above, this configuration is now ready for Zentral MDM push capabilities. To renew an existing push certificate, repeat those steps.

**IMPORTANT** do not let the push/APNS certificates expire! Set a reminder and renew it before the "Not after" date listed, or at a regular interval more frequent than the lifetime of the certificate.

To be able to keep sending notifications to enrolled devices, it is important to renew the existing certificates, and not generate new ones (it is important that the *topic* of a push certificate stays the same). In the [Apple Push Certificate Portal](https://identity.apple.com), look for the existing certificate and click on the `Renew` button, and not on the `Create a Certificate` button.

### MDM vendor certificate (Developer Enterprise Account required)
To generate your own MDM vendor certificate, run the following command to setup a working directory with a vendor certificate request:

```bash
python server/manage.py mdmcerts -d the_working_directory init
```

* Choose a password for the vendor certificate request private key, and remember it!

The content of the working directory should be the following:
```bash
$ ls the_working_directory
vendor.csr  vendor.key
```

 * Sign in to the [Apple Developer Portal](https://developer.apple.com/account) and navigate to [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/certificates/list).
 * Create a new certificate, choose *Services > MDM CSR*.
 * Upload the `vendor.csr` file.
 * Download the generated certificate and store it as `vendor.crt` in the working directory.

### Push/APNS certificate

Run the following command to create an APNS certificate request and sign it with the vendor certificate:

```bash
python server/manage.py mdmcerts -d the_working_directory req COUNTRYCODE
```

 * Choose a password for the push/APNS certificate request private key, and remember it!
 * Enter the password for the MDM vendor certificate private key.

The content of the working directory should be the following:
```bash
$ ls the_working_directory
push.b64  push.csr  push.key  vendor.crt  vendor.csr  vendor.key
```

 * Sign in to the [Apple Push Certificate Portal](https://identity.apple.com).
 * To renew an existing certificate, choose the certificate and click the *Renew* button.
 * To create a new certificate, click the *Create a Certificate* button.
 * Upload the `push.b64` signed certificate request.
 * Download the generated certificate.

Navigate to the Zentral *MDM > Push certificates* section, and either select an existing certificate and click on the *Update* button to renew an existing certificate, or click on the *Add* button to create a new push certificate. Upload the generated certificate, the `push.key` private key, and enter the password of the push certificate private key.

### Renewing a Push/APNS certificate

**IMPORTANT** do not let the push/APNS certificates expire! Set a reminder and renew it before the "Not after" date listed in the column, or at a regular interval more frequent than the lifetime of the certificate.

To be able to keep sending notifications to enrolled devices, it is important to renew the existing certificates, and not generate new ones (it is important that the *topic* of a push certificate stays the same). In the [Apple Push Certificate Portal](https://identity.apple.com), look for the existing certificate and click on the `Renew` button, and not on the `Create a Certificate` button. In the Zentral *MDM > Push certificates* section, find the certificate and click on the *Update* button, and do not *Add* a new certificate.

## Automated Device Enrollment

To use modern automated device enrollment with Zentral, you need to ensure proper synchronization with Apple Business Manager (ABM) or Apple School Manager (ASM). This synchronization requires an MDM server token.

### Prerequisites

- Access to Apple Business Manager (ABM) or Apple School Manager (ASM).
- An MDM server token for syncing with ABM/ASM.

For detailed instructions on general ABM/ASM usage, refer to the [Apple Business User Guide](https://support.apple.com/guide/business/welcome/web). Apple Business Manager is now Apple Business.


### Configure Automated Device Enrollment (formerly known as DEP)

To set up Automated Device Enrollment (ADE) to work with Zentral, follow these steps:

* Navigate to the Zentral *MDM > Overview > DEP Virtual Servers* section and click the *Connect* "power-plug" button in the top right. Do not close this section during the process.
* Next to the text that says "Download the new public key", click the "down-arrow", "Download public key" button.
* Log into your ABM/ASM account and select *Preferences* under your user in the bottom-left corner (assuming your user has the appropriate permissions) and look for the *Device Management Services* section in the middle column, under "API".
* Add a new MDM Server by clicking the "plus-circle" with 'Add' below it at the top of that section, setting a Service Name as you'd prefer. (You may also choose, now or after the entry has been created, to allow Zentral to release devices on your behalf, in which case you'd click that associated radio button as well.)
* Upload the `<your_zentral_domain_name>.zentral.cloud_public_key_<number>_<datetimestamp>.pem` public key as directed in the 'well' section on the right pane, and click the Save button.
* Once the page refreshes, click the `Download Token` button at the top of the right-pane window. A warning will appear indicating this would reset any pre-existing token, but as this the first time you're interacting with this entry it's safe to confirm by clicking the Download Token button.
* Return to Zentral and click the "Choose File" button to upload the MDM server token in the *MDM > Overview > DEP Virtual Servers* section.
* Once an *Enrollment* profile has been created (see the section below), you can assign it as the default enrollment for this token.

To fully utilize ADE, you need to create an *Enrollment* in the *MDM > Overview > Enrollment* section and select the appropriate *Virtual Server* during the setup process (see below). The assigned *Enrollment* will be reflected in the *MDM > DEP Virtual Servers > [Instance Name] > Profile* section, and the devices assigned in ABM/ASM will appear in the *MDM > DEP Virtual Servers > [Instance Name] > Devices* section. You cannot re-use an enrollment that is set as the default for an existing DEP Virtual Server, but the same blueprint can be used for multiple enrollments.

Devices can be assigned from Apple's side to a management service like Zentral via the [ABM](https://support.apple.com/guide/business/create-an-apple-business-api-account-axm33189f66a/1/web/1) or [ASM](https://support.apple.com/guide/apple-school-manager/create-an-api-account-axm33189f66a/1/web/1) API. For device assignments in ABM/ASM to be reflected in Zentral, go to the *MDM > DEP Virtual Servers > [Instance Name]* section and click the `Synchronize` button. The devices will also be visible in the *MDM > Overview > DEP Devices* section. Synchronizations can be triggered per DEP Virtual Server over the Zentral API as well.

Apple can throttle the assignment of the default enrollment. Zentral does not report a failure when this occurs. It counts the throttled devices, writes their serial numbers to its logs, and stops. A throttled device keeps its place in the list of devices to assign, and the next synchronization assigns it again.

### Setup an Enrollment Profile

To set up an Automated Device Enrollment (ADE) in Zentral, you need to create an *Enrollment*. Follow these steps:

* Navigate to the Zentral *MDM > Enrollment* section.
* Check if there is an existing enrollment entry under *DEP Enrollment*. If none exists, click the *Add* button to create a new enrollment profile.
* Fill in or update the required details. Select **Push Certificate**, **SCEP Config**, **Blueprint**, and choose the appropriate *Virtual Server* from the dropdown menu to associate this enrollment with a DEP Virtual Server. Set a **Name** to identify the profile.
* Configure device management options according to your organization’s needs. This includes settings like **Allow Pairing**, **Is Supervised**, and **Is MDM Removable**.
* Enter additional settings, such as **Support Phone Number**, **Support Email Address**, **Language**, and **Region** to provide users with the necessary contact and localization details.
* If applicable, configure user and realm-specific settings. These include **Realm**, **Use Realm User**, **Username Pattern**, and whether the **Realm User is Admin**.
* Review and customize the Setup Assistant settings, choosing which steps to skip during device setup, such as **Skip Apple ID Setup**, **Skip Touch ID/Face ID Setup**, and **Skip iCloud Setup**.
* Once all settings are configured, click *Save* to create the enrollment profile.


**Note:** After creating the *Enrollment*, it’s important to test and review the profile settings. You can edit the enrollment profile anytime by navigating to the *MDM > Enrollment* section in Zentral. Regular testing and revisit for updates are recommended, especially as new major OS versions can introduce additional configurations. To verify that your changes are synced with ABM/ADE, use the *Test* button to download and check the DEP profile from ABM.

Device syncing occurs at scheduled intervals. If the device assignments from ABM/ASM are not reflected in Zentral, go to the *MDM > DEP Virtual Servers > [Instance Name]* section and manually click the `Synchronize` button.

## MDM Blueprints

Blueprints in Zentral are templates that group MDM settings and configurations. They determine which profiles, settings, and apps are applied to managed devices, enabling consistent and standardized management through simple assignment.

### How MDM Blueprints Work

Blueprints include essential settings for inventory collection and its interval, as well as configurations for `FileVault`, `Recovery password`, which are applied in a 1:1 relationship. For `Software Update Enforcement` one or more configurations can be used within a Blueprint, and by applying tags in a multiple-configuration scenario, different enforcement levels can be scoped to tagged device cohorts, enabling fine-grained update strategies across device groups.

These configurations are typically applied by assigning a dedicated blueprint during enrollment, and can be adjusted later if needed.

- **Single assignment**: A device can only be assigned to one blueprint at a time to prevent conflicts.
- **Default enrollment**: Blueprints are typically set initially as the default assignment during Automated Device Enrollment (ADE) when devices are enrolled via Apple Business Manager (ABM) for automatic application of settings. The blueprint can be changed as needed.
- **Transitioning**: When a device is switched from one blueprint to another, the new blueprint’s configurations are applied, and any previous settings not included are removed.
- **Inventory collection**: Inventory data is collected at specified intervals, managed through the MDM protocol. The information is stored and updated as part of a device’s inventory records. The interval can range from a minimum of 4 hours to a maximum of 7 days, with a default of 1 day.

- **Artifacts**: Configuration profiles, Enterprise Apps, and VPP Apps are considered artifacts. When assigned to a Blueprint, they are listed with details such as type, version, platforms, exclusion tags, default shard, and tag shards. Clicking on an artifact allows you to view and edit its details.

- **Enrollment info**: Displays the connected Automated Device Enrollment (DEP) or Over-The-Air (OTA) enrollment configurations. You can click the link to view detailed enrollment information.

### Create a Blueprint

1. Go to *MDM > Overview > Blueprints* in the Zentral interface.
2. Click the *Add* button to create a new blueprint.
3. Enter a *Name* for the blueprint.
4. Set an *Inventory Interval* to determine the frequency of inventory collection.
5. Configure data collection options:
   - *Collect apps*: Select *Yes* or *No*.
   - *Collect certificates*: Select *Yes* or *No*.
   - *Collect profiles*: Select *Yes* or *No*.
6. Click *Save* to create the blueprint.

### Modify a Blueprint

1. Go to *MDM > Overview > Blueprints* and select the blueprint you want to modify.
2. Update fields such as *Name*, *Inventory Interval*, or data collection options as needed.
3. Click *Save* to apply the changes.

### Connect a Blueprint to an Enrollment

1. Go to *MDM > Overview > Enrollments* and select or create an enrollment profile.
2. In the *Blueprint* dropdown menu, select the blueprint you want to link.
3. Click *Save* on the enrollment profile to complete the connection.

For more details on configuring Automated Device Enrollment (ADE), refer to the [Setup an Enrollment Profile](#setup-an-enrollment-profile) section.

## Force artifact install

An operator can force the install of an artifact on one enrolled device or on one enrolled user. Use it when a target artifact is stuck. Examples: a certificate distributed via DDM that failed and does not recover, a Store App that never updates, or an installed profile that must be applied again.

The action works on the recorded install state: the target artifact of the artifact version in scope must exist. When there is no target artifact, the artifact is a new install. Poke the device instead, and the normal pipeline installs the artifact at the next connection. The action is not available when the device is blocked or checked out.

When the operator forces an install:

- Zentral deletes the pending stale commands linked to the artifact. If they were processed later, they could resolve the forced install with the state of a previous install attempt.
- Zentral bumps the retry counts of the target artifact. For a DDM artifact, this changes the `ServerToken` of the declaration, and the device applies the declaration again during the next declarative management synchronization. A failed DDM artifact frozen at the maximum retry count is unblocked. For the other artifacts, Zentral sends a new install command at the next connection.
- Zentral notifies the target (APNs), so that this happens straight away.

A forced install grants one install attempt, plus automatic retries for a DDM artifact if the attempt fails. Any processed target artifact update resolves the pending forced install: a successful install, a failed attempt, or a status report that covers the artifact.

In the web console, the *Force install* button is on the artifact rows of the device and user pages. It only shows for the artifact version in scope. The [HTTP API endpoints](#apimdmdevicesintpkartifactsuuidartifact_pkforce_install) are documented below.

### Force artifact install permission

The action is gated by the `MDM::Action::"forceInstallArtifact"` PBAC action. It takes the inventory machine resource, so a policy can be scoped to a machine or to a meta business unit. The context carries `artifactType`, `artifactID`, `artifactName` and `channel`, so a policy can also be scoped to some artifacts. Example:

```
permit (
  principal in Role::"42",
  action == MDM::Action::"forceInstallArtifact",
  resource
) when {
  context.artifactType == "Store App"
};
```

### Force artifact install events

Each change of a target artifact is recorded as a `target_artifact_update` event. The event for a forced install carries the full request context of the operator: the authenticated user, the source IP, the user agent and the resolved view name. The `target_artifact` payload has two attributes for this feature:

- `force_install_requested_at`: set when the forced install is requested, and back to `null` when it is resolved.
- `retries_exhausted`: `true` on the failure event of the final install attempt, when no automatic retry will follow. Use it to find the artifacts that will not recover on their own.

## Block a device

Zentral releases a blocked device from the MDM, and refuses its new MDM enrollments. An unblocked device can enroll again. In the web console, the *Block* and *Unblock* buttons are in the *Blocked?* row of the device page. The [HTTP API endpoints](#apimdmdevicesintpkblock) are documented below. The [audit trail](#blocking-a-device) records each block and unblock.

### Block device permissions

Two PBAC actions gate the two operations: `MDM::Action::"blockEnrolledDevice"` and `MDM::Action::"unblockEnrolledDevice"`. A role can thus block a device, and not let it enroll again. The two actions take the inventory machine resource, so a policy can be scoped to a machine or to a meta business unit. They are members of the `UserActions` and `AdminActions` groups. Example:

```
permit (
  principal in Role::"42",
  action == MDM::Action::"blockEnrolledDevice",
  resource in Inventory::MetaBusinessUnit::"3"
);
```

## FileVault Configuration

Zentral manages FileVault settings for full disk encryption on macOS devices via MDM. Using a dedicated configuration, it allows the creation and assignment of an individual FileVault configuration to one or more MDM Blueprints. This approach provides centralized control over FileVault application, user experience, and key management, ensuring compliance with the organization’s data encryption policies.

Enforcing FileVault during the Setup Assistant is supported starting from macOS 14.4 and later.

### FileVault Key Escrow

FileVault key escrow ensures that Personal Recovery Keys (PRKs) are securely stored and accessible:

- **Escrow**: Zentral automatically escrows the PRK when FileVault is enabled and enforced via MDM on a device. Zentral deploys a device-specific certificate to encrypt the PRK, ensuring a secure procedure.
- **Authorized Retrieval**: The PRK can be accessed via the Zentral web interface or HTTP API for device recovery. Each retrieval action is audited in the *FileVault PRK Viewed* log, captured per device and transaction.

### Configure FileVault Configuration

To set up a FileVault configuration in Zentral, follow these steps:

1. Navigate to *MDM > Overview > FileVault Configuration*.
2. Configure the following options:
   - *Name*: Enter a display name for the configuration.
   - *PRK Escrow Location Display Name*: Information shown to the end-user indicating where the PRK is stored.
   - *Defer Enablement at Login Only*: Enable FileVault only during login to avoid prompts at logout.
   - *Max Bypass Attempts at Login*: Set the number of times users can bypass FileVault enablement at login.
   - *Show Recovery Key*: Choose whether to display the PRK to users when FileVault is enabled.
   - *Destroy Key on Standby*: Enable this to require a FileVault unlock after hibernation.
   - *PRK Rotation Interval (days)*: Specify an interval for automatic PRK rotation and escrow to Zentral. A value of 0 means no rotation.
   - *PRK Rotation Delay After Reveal (min)*: Specify the delay after which the PRK of a device is rotated and escrowed to Zentral, once it has been revealed. A value of 0 means no rotation after reveal, 5 min is the minimum, and 1440 min (1 day) the maximum. Multiple reveals do not queue up multiple rotations.
3. Click *Save* to apply the configuration.

### Using FileVault Configuration Across Blueprints

A single FileVault configuration can be assigned to multiple blueprints, ensuring consistent encryption settings across various device groups.

### Linking a FileVault Configuration to a Blueprint

1. Navigate to *MDM > Overview > Blueprints*.
2. Select or create a blueprint.
3. Choose the desired FileVault configuration from the *FileVault Configuration* dropdown.
4. Click *Save* to link the configuration to the blueprint.

## Apps and Books

To manage and distribute apps from the Mac App Store or iOS/iPadOS App Store through Zentral, a Content Token is required to sync with Apple Business (formerly Apple Business Manager, ABM) or Apple School Manager (ASM).

### Prerequisites

- Access to Apple Business or Apple School Manager (ASM).
- A Content Token for syncing with Apple Business or ASM.

For detailed instructions on content tokens, refer to [Manage content tokens in Apple Business](https://support.apple.com/guide/business/axme0f8659ec/1/web/1).


### Configure Apps and Books (formerly Apple Volume Purchasing/VPP)

To set up *Apps and Books* to work with Zentral, follow these steps:

* In Apple Business, go to [*Settings > Payments & Billing > Apps & Books*](https://business.apple.com/main/preferences/paymentsandbilling/appsandbooks). In ASM, go to *Preferences > Payments and Billing > Apps and Books*.
* In the Content Tokens section, click *Download* for the device management service.
* Navigate to the Zentral *MDM > Overview > Locations* section.
* Click the `Add` button to create a new location.
* Upload the content token (*.vpptoken) you previously downloaded from Apple Business or ASM.

Content in ASM/ABM *Apps and Books > "AppName" > Manage Licenses* that is assigned or removed from the content token will sync and automatically populate. You will see the total apps and licenses available reflected in Zentral Cloud in the *MDM > Overview > Store apps* section.

Apple gives the free apps an unlimited number of licenses. Zentral shows `unlimited` for the available and total counts of these apps, and does not open an availability incident for them. The Zentral API returns the value that Apple sends, 2147483647.

Apple sends a notification to Zentral when the licenses of a location change. Zentral subscribes to all the notification types that Apple lists. Zentral checks the notification settings of each location at Apple when it syncs the location, and updates them when they are not correct.

A notification that Zentral does not process, for example the test notification that Apple sends when the settings change, is kept as an `mdm_apps_books_notification` event. When a free app is removed from a location, Zentral sets its counts to 0 and deletes its device assignments. The sync of the location does the same for any app that Apple no longer lists. The store apps that use it stay in Zentral.

### Renew the content token

A content token becomes invalid one year after its creation. It also becomes invalid when the password of the Managed Apple Account that downloaded it changes. Apple then rejects the license assignments, and the devices do not get their apps. The location page in Zentral shows the expiration date of the token, with a warning 15 days before this date.

To renew the token:

* Download a new content token, with the first two steps above.
* In the Zentral *MDM > Overview > Locations* section, open the location and click the *Edit Location* button.
* Upload the new content token, and click *Save*.

Do not add a new location for the new token. The store apps in Zentral use the licenses of the existing location.

## Software Update Enforcement Configuration

Zentral uses Declarative Device Management (DDM) to configure policies for enforcing software updates across Apple platforms (macOS, iOS, iPadOS, tvOS). These policies ensure that devices update to a specific OS version by a defined target date and time, while allowing users to install the update at a time convenient for them (prior to the enforcement date).

The configuration allows an optional *Details URL* setting, which is displayed in update messages on the device. This can provide a link to additional information (e.g., internal or public documentation) for end users.

Zentral offers two variants for setting up a Software Update Enforcement configuration:

- **One-Time**

    This type is standard DDM to specify the **Target OS version** (e.g.,`15.2`), optionally the **Target build version** (e.g., `24C101`), and a **Target local date and time** (e.g., `2024-12-17 09:30:00`) as a single policy to enforce the update. When new OS versions become available that need to be enforced, this configuration requires manual updates.


- **Latest**

  This type automatically enforces the latest available OS version up to a **Maximum target OS version**. Zentral will use the *device identifier* and match information from the *Apple Software Lookup Service* to return the latest OS version (e.g., `16` to install all macOS 15 updates on your fleet, but to stop before installing 16). Set the **Delay in days** following the software release and a **Target local time** to configure the enforcement time (e.g.`7` for 7 days and `09:30:00` for 9:30 a.m.).

    A device only receives the enforcement when Zentral finds an update for it. A device already running a version *newer* than the one Zentral picked - because it is past the *Maximum target OS version*, or because it shipped above it - is left out, and is enforced again as soon as a newer update below the maximum is published. This mode depends on the software updates being synchronized from the *Apple Software Lookup Service*: while none are known, no device can be enforced, and Zentral logs an error for each of them.

In both types, if a user does not install the update by the specified deadline, it is automatically enforced. Enforcement times are based on the device's local time zone, allowing a single configuration to work seamlessly across different regions.

To read more about Apple's logic for enforcing software updates, refer to the [Apple Platform Deployment Guide](https://support.apple.com/en-gb/guide/deployment/depd30715cbb/1/web/1.0).


### Configuring Software Update Enforcement

To create and manage software update enforcement settings in Zentral, follow these steps:

1. Navigate to *MDM > Overview > Software Update Enforcements*.
2. Click *the + sign to create new software update enforcement*
3. Complete the following options:
   - *Name*: Enter a display name for the configuration.
   - *Details URL*: (Optional) A URL link, to provide info for end users.
   - *Platforms*: Select the platforms to which the enforcement applies (iOS, iPadOS, macOS, tvOS).
   - *Tags*: Add tags to specify which devices or groups the configuration will apply to.
   - *Minimum device OS version* and *Maximum device OS version*: (Optional) Limit the configuration to the devices that run an OS version in this range. See [Scoping an enforcement by device OS version](#scoping-an-enforcement-by-device-os-version).
   - *Type*: Choose the direction of how the enforcement schedule is set (as outlined above):
        - **One-Time**: Set the *Target OS version*, *Target build version* (optional), and *Target local date and time*.
        - **Latest**: Set the *Maximum target OS version*, *Delay in days*, and *Target local time*.
4. Click *Save* to store the configuration.

### Linking a Software Update Enforcements Configuration to a Blueprint

1. Navigate to *MDM > Overview > Blueprints*.
2. Select or create a Blueprint.
3. Select the desired Software Update Enforcements configuration from the *Software Update Enforcements* list.
4. Click *Save* to link the configuration(s) to the Blueprint.

### Enforcing Updates on Different Schedules

Multiple configurations for enforcing software updates can be used within a single blueprint, each targeting specific device groups based on tags. This setup enables gradual rollouts with enforcement based on predefined schedules for different groups of tagged devices. When combined with *Latest Mode*, this approach eliminates the need for manual adjustments with each Apple OS release while maintaining the predefined schedules.

### Scoping an enforcement by device OS version

A configuration can be limited to the devices that run an OS version in a range. Set a *Minimum device OS version*, a *Maximum device OS version*, or both. A device matches when its OS version is greater than or equal to the minimum, and lower than the maximum. The maximum is excluded: a maximum of `27` matches the devices on `26.4`, and not the devices on `27.0`. A bound is a version with at most three components, such as `26` or `26.3.1`, without a supplemental extra such as `(a)`. The range is compared to the OS version the device reports, so a device that has not reported it yet does not match a configuration with a range.

Use it to keep two major versions on their own updates in one blueprint. One configuration with a device OS version range of `26` to `27` and a *Maximum target OS version* of `27` keeps the macOS 26 devices on the latest macOS 26 update. A second configuration with a range of `27` to `28` and a *Maximum target OS version* of `28` does the same for the macOS 27 devices. Without the range, a device above the *Maximum target OS version* of the configuration does not get an enforcement.

When several configurations of a blueprint match a device, Zentral selects one of them in this order:

1. The configuration with the most tags in common with the device. A configuration with no tag in common with the device is never selected.
2. Among the configurations with the same number of common tags, a configuration with a device OS version range, before a configuration without one.
3. The oldest configuration, with a warning in the logs. Two configurations that match the same device with the same rank are a mistake in the setup.

The tags rank before the range, so that a tag can move a device out of its OS version cohort. To upgrade some of the macOS 26 devices to macOS 27, in the blueprint above:

1. Create a configuration with a tag, for example `upgrade-27`, no device OS version range, and a *Maximum target OS version* of `28`.
2. Add it to the blueprint, and add the tag to the devices. The tag ranks before the range of the macOS 26 configuration, so the tagged devices are enforced to the latest macOS 27 update, and the other macOS 26 devices stay on macOS 26.
3. After the upgrade, the tagged configuration still matches and keeps the device on the latest macOS 27 update. Remove the tag at any time: the macOS 27 configuration takes over with the same target.

A blueprint has one software update enforcement declaration. A device that moves from one configuration to another gets the new target in the same declaration, and never holds two enforcements. The page of an enrolled device shows the configuration that Zentral selected for it, with the target version and date of its declaration, or that there is no update to enforce.

### Using a Software Update Enforcement configuration in multiple Blueprints

A single Software Update Enforcement configuration can be assigned to multiple blueprints, ensuring a consistent enforcement schedule and user experience across the devices and Apple platforms (macOS, iOS, iPadOS, tvOS).

### Update a Software Update Enforcement Configuration

To update an existing configuration:

1. Navigate to *MDM > Overview > Software Update Enforcements*.
2. In the list of configurations, click the *Edit button* right hand to the software update enforcement you want to modify.
3. Make the necessary adjustments as described in the configuration steps above.
4. Click *Save* to store the updated configuration.

### Removing a Software Update Enforcement Configuration

A Software Update Enforcement configuration can only be deleted if it is no longer linked to any blueprint. If the delete button is not visible, check the associated blueprints to ensure the configuration is no longer in use.

1. Navigate to *MDM > Overview > Software Update Enforcements*.
2. Click the configuration name to review its settings before deleting and use the *Delete button* next to the configuration. Alternatively, you see a delete button already in the list right to the name.

## Apple Beta Program Enrollment

Apple Business Manager (ABM) and Apple School Manager (ASM) organizations can enroll supervised devices into [AppleSeed for IT](https://appleseed.apple.com/sp/welcome) beta programs without requiring each user to sign in with an Apple Account. Apple issues per-organization *beta enrollment tokens* through ABM/ASM, and Zentral lets you browse the tokens for any connected DEP virtual server so you can hand-craft a Declarative Device Management (DDM) declaration that opts devices into a chosen beta program.

This section covers:

1. One-time prerequisites in ABM/ASM.
2. Browsing the available beta tokens in Zentral.
3. Hand-crafting a Software Update Settings DDM declaration that uses one of those tokens.
4. Deploying the declaration via a Blueprint.

### Prerequisites

- The DEP virtual server's organization has accepted the AppleSeed for IT terms in ABM/ASM. Sign in to Apple Business Manager / Apple School Manager as an Administrator or Device Manager and accept the terms on behalf of the organization.
- Target devices are **supervised**.
- Target devices run at least:
  - macOS **15.4**
  - iOS **18.0**
  - tvOS **18.4**
  - visionOS **26.0**
- watchOS is not supported by the `com.apple.configuration.softwareupdate.settings` declaration.

If the prerequisites aren't met, the device will silently ignore the `Beta` block.

### Browse the beta tokens

1. Navigate to *MDM > Overview > DEP virtual servers*.
2. Open the virtual server backed by the ABM/ASM organization that accepted the AppleSeed terms.
3. Scroll to the *Beta enrollment tokens* section at the bottom of the page.
4. Click the refresh icon to fetch the current tokens from Apple. The table lists every available program with three columns:

| OS         | Program                              | Token                                   |
|------------|--------------------------------------|-----------------------------------------|
| `iOS`      | iOS 26 AppleSeed Beta                | `brUNC1K9urL1UhHAY9SuQL22GmyLgZX64F…`   |
| `OSX`      | macOS Tahoe 26 AppleSeed Beta        | `ami32JBFLwxXVbjUnj9rGYwdiMNNjcSsVS…`   |
| `tvOS`     | tvOS 26 AppleSeed Beta               | `6pd7bq2PgbuWmLSdfnCGNY5QbXPcV8w7fn…`   |
| `visionOS` | visionOS 26 AppleSeed Beta           | `LxExaYfhLPyDJJcCJ62engGutE8sEQyrgb…`   |

Notes on the data:

- Apple uses its own OS vocabulary — note `OSX` for macOS, plus `visionOS`, `watchOS`, `homePodOS`. Use the strings as-is when picking the right program.
- Multiple programs can be listed per OS (e.g. `iOS 17`, `iOS 18`, `iOS 26`, `iOS 27`) — pick by the program *title* shown in the second column.
- Zentral does not cache the result. Every refresh hits Apple's endpoint.
- Tokens are tied to OS upgrade periods and rotate over time. Re-fetch and update the declaration whenever Apple withdraws or rotates a program.

### Compose a Software Update Settings declaration

The beta token rides inside a [`com.apple.configuration.softwareupdate.settings`](https://github.com/apple/device-management/blob/release/declarative/declarations/configurations/softwareupdate.settings.yaml) declaration's `Beta` block. Two flavours, depending on whether you want to force or offer enrollment.

#### Force enrollment into a single program — `RequireProgram`

The device is enrolled automatically. The user cannot opt out from Software Update settings.

```json
{
  "Type": "com.apple.configuration.softwareupdate.settings",
  "Identifier": "com.example.beta.ios26.required",
  "Payload": {
    "Beta": {
      "ProgramEnrollment": "AlwaysOn",
      "RequireProgram": {
        "Description": "iOS 26 AppleSeed Beta",
        "Token": "brUNC1K9urL1UhHAY9SuQL22GmyLgZX64F8cVe4i34zqkgULcaFc2ubHfN3sPiFK"
      }
    }
  }
}
```

#### Offer one or more programs — `OfferPrograms`

The listed programs appear in Software Update settings; the user picks which one (if any) to enroll into.

```json
{
  "Type": "com.apple.configuration.softwareupdate.settings",
  "Identifier": "com.example.beta.ios.offer",
  "Payload": {
    "Beta": {
      "ProgramEnrollment": "Allowed",
      "OfferPrograms": [
        {
          "Program": {
            "Description": "iOS 27 AppleSeed Beta",
            "Token": "brACC1K9urL1UhHAY9SuQL22GmyLgZX64F8cVe4i34zqkgULcaFc2ubHfN3sPiFK"
          }
        },
        {
          "Program": {
            "Description": "iOS 18 AppleSeed Beta",
            "Token": "abcd3DDm1kmRP7oxZCYt78fM6R7AiaYTazQzM9XwfLb9tBf7dSXKD4fXk2LgMLxs"
          }
        }
      ]
    }
  }
}
```

Field reference:

- `Identifier`: must be unique. Use a reverse-DNS string you control.
- `ServerToken`: optional in the source you paste — Zentral assigns a fresh UUID if you omit it, and re-generates it whenever the declaration changes.
- `ProgramEnrollment`: `AlwaysOn` (forces the program in `RequireProgram`), `Allowed` (offers the programs in `OfferPrograms`), or `AlwaysOff` (removes the device from any beta program it had previously joined).
- `Description`: human-readable label shown on the device. It doesn't have to match Apple's program title verbatim, but copying it across keeps things obvious.
- `Token`: paste the value from the Zentral *Beta enrollment tokens* table for the program you want.

The full set of keys (including `Notifications`, `Deferrals`, `AutomaticActions`, …) is documented in [Apple's schema](https://github.com/apple/device-management/blob/release/declarative/declarations/configurations/softwareupdate.settings.yaml). The `Beta` block can coexist with other Software Update settings in the same declaration.

### Updating a declaration when Apple rotates a token

Apple rotates beta enrollment tokens between OS upgrade periods. When that happens, you have to check and re-fetch your tokens and update the declaration.


## Recovery Password Configuration

Recovery Password Configuration manages both **recoveryOS password protection** for Apple Silicon Macs and **firmware password protection** for Intel-based Macs via MDM. This prevents unauthorized access when Macs are started in recovery mode.

There are two types of passwords, static passwords, which set the same password for all devices, and dynamic passwords, which generate unique passwords for each device. A password rotation can be set only for dynamic passwords, the password rotation interval can be set in days (a value of `0` disables rotation). A rotation can also be scheduled after each reveal of the password, either in the Zentral UI or via the API, with a delay in minutes long enough for the password to be used first (a value of `0` disables it, `5` min minimum, `1440` min – 1 day – maximum). Multiple reveals do not queue up multiple rotations. For Intel-based Macs, there is an extra checkbox to enable firmware password rotation, as Zentral needs to send a reboot command via MDM to apply the new password.

### Configuring a Recovery Password

1. Navigate to *MDM > Recovery Password Configurations*.
2. Click the *Add* button to create a new configuration.
3. Complete the following options:
   - **Name**: Enter a display name for the configuration.
   - **Dynamic Password**: Enable to generate unique passwords for each device.
   - **Static Password**: Provide a static password for all devices *(only available when Dynamic Password is disabled)*.
   - **Rotation Interval (days)**: Set the interval for automatic password rotation. Enter `0` to disable rotation.
   - **Rotation Delay After Reveal (min)**: Set the delay after which the password of a device is rotated, once it has been revealed. Enter `0` to disable rotation after reveal.
   - **Rotate Firmware Password**: Enable firmware password rotation *(only for Intel-based Macs; a reboot is required to apply the new password)*.
4. Click *Save* to apply the configuration.

### Linking a Recovery Password Configuration to a Blueprint

1. Navigate to *MDM > Overview > Blueprints*.
2. Select or create a Blueprint to edit.
3. Add the recovery password configuration to the blueprint.
4. Click *Save* to link the configuration to the Blueprint.

A recovery password configuration can be applied to multiple blueprints.

### Update a Recovery Password Configuration

To update an existing configuration:

1. Navigate to *MDM > Overview > Recovery Password Configurations*.
2. Locate the desired configuration and click the *Edit* button next to it.
3. Adjust the settings as needed (refer to the configuration steps for guidance).
4. Click *Save* to apply the changes.

### Remove a Recovery Password Configuration

A Recovery Password Configuration can only be deleted if it is not linked to any Blueprint. If the *Delete* button is unavailable, check associated Blueprints and ensure the configuration is no longer in use.

1. Navigate to *MDM > Overview > Recovery Password Configurations*.
2. Review the configuration by clicking its name.
3. Use the *Delete* button in the list view or on the configuration details page.
4. Confirm the deletion when prompted.

## DDM status reports

Zentral keeps the declarative management status reports that the devices send, on the device channel and on the user channels. A full report carries every status item of the device or the user. A partial report carries the items that changed. Zentral rebuilds the current status from the latest full report and the reports after it.

Zentral keeps the reports of the devices on iOS, iPadOS and tvOS 17 or later, and on macOS 14 or later. The older versions do not mark their full reports, so Zentral could never delete their reports. For these devices, Zentral still updates the device values from the reports, for example the FileVault status, but it does not keep the reports.

### Cleanup

The `cleanup_mdm_status_reports` management command deletes the old reports:

```
python server/manage.py cleanup_mdm_status_reports [--days N] [--quiet]
```

* `--days`: the number of days of reports to keep. Defaults to `30`, or to the value of [`status_report_retention_days`](#status_report_retention_days).
* `--quiet`: no output.

For each device and user, the command keeps the newest full report received before that period, and every report after it, because Zentral rebuilds the status from them. A device or a user without a full report before that period keeps all its reports.

Zentral does not run the command. Run it once a day. Two runs at the same time give the same result as one run.

The command posts an `mdm_status_report_cleanup_started` event, and an `mdm_status_report_cleanup_finished` event. For each table, the second event gives the number of deleted reports, the duration, and the largest number of reports that one device or user keeps.

## Audit trail

Operator actions are recorded as `zentral_audit` events. Each one carries the full request context — the authenticated user (including whether an API token was used, and which one), the source IP, the user agent, the HTTP method, the path and the resolved view name. Actions that target a single device are also tagged with its serial number, so they appear in that device's event timeline.

Actions Zentral takes on its own — the inventory refreshes, artifact installations and other work scheduled while a device checks in — are not part of this audit trail. It records operator actions.

### Commands

Every command an operator creates is recorded with the `created` action. This covers both entry points:

- the *New command* forms in the web interface, under a device's detail page
- the `erase/`, `lock/` and `send_custom_command/` HTTP API endpoints

Command events are linked to the command UUID, and carry the serialized command. Deleting a queued command is audited the same way, with the `deleted` action.

#### Command parameters and secrets

The command parameters are included in the audit event, but a parameter is only serialized verbatim if the command explicitly declares it as safe to log. Every other parameter is reported by name with a placeholder value, so the audit trail records that a parameter was supplied without disclosing it:

- `<redacted>` — a secret, such as the PIN of a *Device lock* or *Erase device* command, or the new password of a *Set firmware password*, *Set recovery lock* or *Set auto admin password* command
- `<omitted>` — a parameter that is not declared as safe to log

Commands that carry no parameters have no parameters entry at all.

*Custom* commands are a special case, because their property list payload is written by an operator and can hold anything. Only the shape of the payload is audited: its `RequestType` and the names of the other top level keys, never their values.

```json
{
  "action": "created",
  "object": {
    "model": "mdm.devicecommand",
    "pk": "42",
    "new_value": {
      "name": "DeviceLock",
      "uuid": "8f2c1b9e-...",
      "kwargs": {"Message": "Lost laptop", "PIN": "<redacted>"}
    }
  }
}
```

### Changing a device's blueprint

Assigning a device to another blueprint, or removing it from one, is recorded with the `updated` action, with the previous and the new blueprint in the event.

### Poking a device

Poking a device or a user sends it an APNs notification so that it checks in. It changes nothing, so there is no audit event for it — but the `mdm_device_notification` event it produces carries the request context of the operator who asked, alongside the device serial number and whether Apple accepted the notification.

The notifications Zentral sends on its own, while reconciling artifacts or handling an Apps and Books notification, carry no request, which is how an operator poke can be told apart from one Zentral decided on.

A device or a user that never connected after its enrollment is notified every 30 seconds during the first five minutes. After that, Zentral waits longer and longer between two notifications: a tenth of the time since the enrollment, and one day at most.

The linked objects of an `mdm_device_notification` event contain the meta business units of the device in the inventory. When the inventory has none, for example before the first inventory of the device, they contain the meta business unit of its latest enrollment.

### Blocking a device

Blocking and unblocking a device are recorded with the `updated` action, from the *Block*/*Unblock* buttons on the device detail page as well as from the `block/` and `unblock/` HTTP API endpoints. The transition is visible in the `blocked_at` field, which is `null` when the device is not blocked:

```json
{
  "action": "updated",
  "object": {
    "model": "mdm.enrolleddevice",
    "pk": "42",
    "prev_value": {"serial_number": "C02...", "blocked_at": null},
    "new_value": {"serial_number": "C02...", "blocked_at": "2026-08-01T09:15:22"}
  }
}
```

A request that would not change anything — blocking a blocked device, or unblocking one that is not blocked — is rejected and records nothing.

Note that a device can also become unblocked without an operator: a full state purge, which happens when a device re-enrolls, clears `blocked_at` along with the rest of the device state. That is not an operator action and is not audited here, so a device that appears blocked in the audit trail may since have been released by re-enrolling.

### Automated Device Enrollment devices

Assigning an enrollment profile to a device, and refreshing its record from Apple, are recorded with the `updated` action, tagged with the device serial number. The event reports every attribute Apple can change on the record, so a refresh shows what actually moved. An assignment made over the HTTP API is recorded the same way as one made from the web interface.

A refresh that Apple answers with an unknown serial number still marks the record as deleted, so it is recorded too. A profile assignment Apple refuses changes nothing and records nothing.

Disowning a device has its own event, `dep_device_disowned`, rather than an audit event.

Changes Apple makes are **not** audit events. A synchronization with Apple Business Manager posts a `dep_device_change` event instead, tagged `mdm` and `dep`, and not `zentral`: they are machine generated, one per device the synchronization found a change on, and they would bury the operator actions in the audit trail. The payload is an audit event's, so a DEP device has one history whichever end changed it:

```json
{
  "action": "updated",
  "origin": "sync",
  "object": {
    "model": "mdm.depdevice",
    "pk": "42",
    "prev_value": {"serial_number": "C02...", "profile_status": "pushed", "enrollment": {"pk": 3}},
    "new_value": {"serial_number": "C02...", "profile_status": "empty", "enrollment": null}
  }
}
```

The `origin` says which end of Zentral was talking to Apple: `sync` for a synchronization, `default_enrollment_assignment` for the task that assigns a virtual server's default enrollment. All the events of one run share the same metadata `id`.

Two kinds of change post nothing:

- a device Apple reports **unchanged**, which a full fetch does for the whole fleet on every run
- a device whose stored record only moved because of the **operation itself**, `last_op_type` and `last_op_date`, which a delta synchronization reports for attributes Zentral does not store. A deletion is still reported, even when it is all that moved.

The first synchronization of a virtual server reports every device it finds, like any other. A virtual server usually fills up progressively, so those are real additions rather than an import artefact.

A device Apple stops reporting is recorded with the `updated` action, not `deleted`: the record stays in Zentral, with its `last_op_type` moved to `deleted`.

### Artifacts and blueprints

Artifacts decide which profiles, apps and declarations get installed, and linking one to a blueprint deploys it to every device using that blueprint. Both are audited with the `created`, `updated` and `deleted` actions, from the web interface as well as from the HTTP API:

- creating, updating and deleting an **artifact**, whichever form was used — declaration, certificate asset, data asset, enterprise app, profile, provisioning profile or an app from the Apps and Books catalog
- creating a new **artifact version**, through the upgrade forms, and updating or deleting an existing one
- linking an artifact to a **blueprint**, changing how it is scoped there, and unlinking it

Blueprints themselves, along with the FileVault, recovery password and software update enforcement configurations, are audited the same way, as are the realm group tag mappings, which decide the tags a device inherits from its user's groups.

### Push certificates, DEP tokens and locations

Creating, replacing and deleting the credentials Zentral uses to manage and enroll devices are audited: the APNs push certificate, the Automated Device Enrollment token, and the Apps and Books locations.

**No key material is ever recorded.** The push certificate's private key, and the DEP token's private key, consumer secret and access secret, are left out of the events entirely, as are the OAuth consumer key and access token. What is recorded is the metadata an auditor can act on — the certificate's topic and validity window, the token's expiry and last sync — and a SHA-256 fingerprint of the certificate in place of the certificate itself:

```json
{"action": "updated",
 "object": {"model": "mdm.pushcertificate",
            "prev_value": {"name": "APNS", "topic": null, "certificate_sha256": "6b86b273…"},
            "new_value": {"name": "APNS", "topic": "com.apple.mgmt.External.…",
                          "certificate_sha256": "d4735e3a…"}}}
```

The fingerprint is what makes a renewal legible: it tells a certificate that was genuinely replaced from one that was uploaded again unchanged.

Connecting a virtual server is audited too. Uploading a server token for an account Zentral does not know yet is recorded as a `created` virtual server; uploading one for an account it already has replaces that server's token instead, and is recorded as an `updated` virtual server with the token changing. Starting the connect flow and cancelling it records nothing, because the token it prepares up front carries no credential and no server.

### Enrollments

An enrollment is the path onto the MDM, so creating one, changing it and revoking it are all audited, for the Automated Device Enrollment, OTA and user enrollment types alike, from the web interface as well as the HTTP API. A revocation is reported with the `updated` action, and shows up as the `is_revoked` and `revoked_at` fields of the enrollment secret changing:

```json
{
  "action": "updated",
  "object": {
    "model": "mdm.otaenrollment",
    "prev_value": {"name": "…", "enrollment_secret": {"is_revoked": false}},
    "new_value": {"name": "…", "enrollment_secret": {"is_revoked": true,
                                                     "revoked_at": "2026-08-01T09:15:22"}}
  }
}
```

The enrollment secret itself is never included — only its metadata, such as its quota, request count, expiry, revocation and the business unit, tags and serial numbers it is restricted to. Revoking an already revoked enrollment changes nothing and records nothing.

For Automated Device Enrollment, the enrollment only exists once Apple has accepted the profile, so a failed call to Apple records nothing either.

## Enrollment secrets

The view permission of an enrollment opens it. Its secret has one PBAC action for each kind of enrollment, on the enrollment:

* `MDM::Action::"viewOTAEnrollmentSecret"`: the secret in `/api/mdm/ota_enrollments/`, and the profile download of the console.
* `MDM::Action::"viewDEPEnrollmentSecret"`: the secret in `/api/mdm/dep_enrollments/`, and the check page, which prints the profile that Apple holds for the enrollment.
* `MDM::Action::"viewUserEnrollmentSecret"`: the service discovery URL on the page of the user enrollment.

Without the action, the API gives a `null` secret, the profile download and the check page are a 403, and the user enrollment page has no service discovery URL. See [Enrollment secrets and PBAC](inventory.md#enrollment-secrets-and-pbac).

## HTTP API

### Requests

#### Authentication

API requests are authenticated using a token in the `Authorization` HTTP header:

```
Authorization: Token the_token_string
```

See [API authentication](core.md#api-authentication) for how to create a service account, issue a token for it and set an expiry.

### `/api/mdm/dep/devices/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewDEPDevice"`
 * available filters:
    * `device_family`
    * `enrollment`
    * `is_replacement_device`
    * `profile_status`
    * `profile_uuid`
    * `serial_number`
    * `virtual_server`
 * available orderings:
    * `created_at`
    * `last_op_date`
    * `updated_at`
 * pagination:
    * `limit` (max `500`, `50` by default)
    * `offset`

Use this endpoint to list the DEP devices.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/dep/devices/?last_op_type=added&ordering=-last_op_date" \
  | python3 -m json.tool
```

Response:

```json
{
    "count": 1,
    "next": null,
    "previous": null,
    "results": [
        {
            "id": 14,
            "virtual_server": 7,
            "serial_number": "XXXXXXXXXXXX",
            "asset_tag": "",
            "color": "SPACE GRAY",
            "description": "MBP 13.3 SPG/8C CPU/8C GPU",
            "device_family": "Mac",
            "model": "MacBook Pro 13\"",
            "os": "OSX",
            "eid": "",
            "imei": [],
            "meid": [],
            "bluetooth_mac_address": "14:98:77:aa:bb:01",
            "ethernet_mac_address": "14:98:77:aa:bb:02",
            "wifi_mac_address": "14:98:77:aa:bb:03",
            "is_replacement_device": false,
            "device_assigned_by": "admin@example.com",
            "device_assigned_date": "2024-12-02T16:52:49",
            "mdm_migration_deadline": null,
            "last_op_type": "modified",
            "last_op_date": "2024-12-02T16:52:49",
            "released_by_replacement": false,
            "profile_status": "pushed",
            "profile_uuid": "464921fa-a370-4bad-9a6f-9e3a8a73d94a",
            "profile_assign_time": "2024-12-01T13:12:11",
            "profile_push_time": "2024-12-02T16:02:47",
            "enrollment": 4,
            "disowned_at": null,
            "created_at": "2024-07-29T19:13:12.160287",
            "updated_at": "2024-12-03T16:46:26.703479"
        }
    ]
}
```

### `/api/mdm/dep/devices/<int:pk>/`

 * methods: `GET`, `PUT`
 * PBAC actions:
    * `MDM::Action::"viewDEPDevice"`
    * `MDM::Action::"updateDEPDevice"`

Use this endpoint to get a DEP device detail information and change its enrollment.

Example to get the DEP device detail information:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/dep/devices/14/ \
  | python3 -m json.tool
```

Response:

```json
{
    "id": 14,
    "virtual_server": 7,
    "serial_number": "XXXXXXXXXXXX",
    "asset_tag": "",
    "color": "SPACE GRAY",
    "description": "MBP 13.3 SPG/8C CPU/8C GPU",
    "device_family": "Mac",
    "model": "MacBook Pro 13\"",
    "os": "OSX",
    "eid": "",
    "imei": [],
    "meid": [],
    "bluetooth_mac_address": "14:98:77:aa:bb:01",
    "ethernet_mac_address": "14:98:77:aa:bb:02",
    "wifi_mac_address": "14:98:77:aa:bb:03",
    "is_replacement_device": false,
    "device_assigned_by": "admin@example.com",
    "device_assigned_date": "2024-12-02T16:52:49",
    "mdm_migration_deadline": null,
    "last_op_type": "modified",
    "last_op_date": "2024-12-02T16:52:49",
    "released_by_replacement": false,
    "profile_status": "pushed",
    "profile_uuid": "464921fa-a370-4bad-9a6f-9e3a8a73d94a",
    "profile_assign_time": "2024-12-01T13:12:11",
    "profile_push_time": "2024-12-02T16:02:47",
    "enrollment": 4,
    "disowned_at": null,
    "created_at": "2024-07-29T19:13:12.160287",
    "updated_at": "2024-12-03T16:46:26.703479"
}
```

Example to assign an enrollment/profile:

```bash
curl -XPUT \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  -H "Content-Type: application/json" -d '{"enrollment": 4}' \
  https://$ZTL_FQDN/api/mdm/dep/devices/14/ \
  | python3 -m json.tool
```

Response:

```json
{
    "id": 14,
    "virtual_server": 7,
    "serial_number": "XXXXXXXXXXXX",
    "asset_tag": "",
    "color": "SPACE GRAY",
    "description": "MBP 13.3 SPG/8C CPU/8C GPU",
    "device_family": "Mac",
    "model": "MacBook Pro 13\"",
    "os": "OSX",
    "eid": "",
    "imei": [],
    "meid": [],
    "bluetooth_mac_address": "14:98:77:aa:bb:01",
    "ethernet_mac_address": "14:98:77:aa:bb:02",
    "wifi_mac_address": "14:98:77:aa:bb:03",
    "is_replacement_device": false,
    "device_assigned_by": "admin@example.com",
    "device_assigned_date": "2024-12-02T16:52:49",
    "mdm_migration_deadline": null,
    "last_op_type": "modified",
    "last_op_date": "2024-12-02T16:52:49",
    "released_by_replacement": false,
    "profile_status": "pushed",
    "profile_uuid": "464921fa-a370-4bad-9a6f-9e3a8a73d94a",
    "profile_assign_time": "2024-12-03T16:46:26",
    "profile_push_time": null,
    "enrollment": 4,
    "disowned_at": null,
    "created_at": "2024-07-29T19:13:12.160287",
    "updated_at": "2024-12-03T16:46:26.703479"
}
```

### `/api/mdm/dep/devices/<int:pk>/disown/`

 * methods: `POST`
 * PBAC action: `MDM::Action::"disownDEPDevice"`

Use this endpoint to get a DEP device detail information and change its enrollment.

Example to get the DEP device detail information:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/dep/devices/14/disown/ \
  | python3 -m json.tool
```

Response:

```json
{
    "result": "SUCCESS"
}
```

### `/api/mdm/dep/virtual_servers/<int:pk>/sync_devices/`

 * method: `POST`
 * PBAC action: `MDM::Action::"viewDEPVirtualServer"`

Use this endpoint to trigger a DEP virtual server devices sync.

To force a full sync for all devices, use `?full_sync` or `?full_sync=true` as query string.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/dep/virtual_servers/1/sync_devices/ \
  | python3 -m json.tool
```

Response:

```json
{
  "task_id": "b1512b8d-1e17-4181-a1c3-93a7243fddd4",
  "task_result_url": "/api/task_result/b1512b8d-1e17-4181-a1c3-93a7243fddd4/"
}
```

### `/api/mdm/devices/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewEnrolledDevice"`
 * available filters:
     * `serial_number`
     * `udid`
     * `tags`
     * `excluded_tags`
     * `short_name`
     * `email`
 * available orderings:
     * `created_at`
     * `last_seen_at`
     * `updated_at`
 * pagination:
     * `limit` (max `500`, `50` by default)
     * `offset`

Use this endpoint to list the MDM enrolled devices.

`tags` and `excluded_tags` can be repeated to specify multiple machine tags. The `ID` of the tags must be used.
`short_name` is the username of the MDM managed device user account.
`email` is the email of the realm user who authenticated during the MDM enrollment.
sessions.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/?serial_number=012345678910
```

Response:

```json
{
    "count": 1,
    "next": null,
    "previous": null,
    "results": [
        {
            "id": 27,
            "udid": "2A7F9BCE-9B52-4073-BE21-E419C85068E9",
            "serial_number": "012345678910",
            "name": "John’s Mac mini",
            "users": [
              {
                "id": 29,
                "enrollment_id": null,
                "user_id": "0D3E9724-6740-4115-BCC8-3045285AF8C5",
                "long_name": "John Smith",
                "short_name": "john",
                "declarative_management": true,
                "last_ip": "1.1.1.1",
                "last_seen_at": "2024-02-17T20:31:35.148923",
                "created_at": "2023-08-06T14:44:02.829422",
                "updated_at": "2024-02-17T20:31:35.149274"
              }
            ],
            "realm_user": {
              "pk": "e63e7640-d894-4121-bb2b-5e46f33322e0",
              "email": "john.smith@zentral.com",
              "username": "john_smith"
            },
            "model": "Mac14,2",
            "platform": "macOS",
            "os_version": "15.6.1",
            "build_version": "24G90",
            "apple_silicon": true,
            "cert_not_valid_after": "2026-09-05T14:32:40",
            "cert_att_serial_number": "012345678910",
            "cert_att_udid": "1111-2222-3333",
            "blueprint": 1,
            "awaiting_configuration": false,
            "declarative_management": true,
            "dep_enrollment": true,
            "user_enrollment": false,
            "user_approved_enrollment": true,
            "supervised": true,
            "bootstrap_token_escrowed": true,
            "filevault_enabled": true,
            "filevault_prk_escrowed": false,
            "recovery_password_escrowed": false,
            "admin_guid": null,
            "admin_shortname": null,
            "admin_password_escrowed": false,
            "activation_lock_manageable": true,
            "last_ip": "1.1.1.1",
            "last_seen_at": "2025-09-04T14:33:05.817386",
            "last_notified_at": "2025-09-09T10:54:43.798841",
            "checkout_at": null,
            "blocked_at": null,
            "created_at": "2025-09-02T14:46:54.885897",
            "updated_at": "2025-09-04T14:33:05.817441"
        }
    ]
}
```

### `/api/mdm/devices/<int:pk>/admin_password/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewAdminPassword"`

Returns the decrypted auto admin password for an MDM enrolled device.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/admin_password/
```

Response:

```json
{
  "id": 27,
  "serial_number": "012345678910",
  "admin_password": "ABCDEF-012345-ABCDEF-012345"
}
```

### `/api/mdm/devices/<int:pk>/artifacts/<uuid:artifact_pk>/force_install/`

 * method: `POST`
 * PBAC action: `MDM::Action::"forceInstallArtifact"`

Use this endpoint to force the install of an artifact on an enrolled device. See [Force artifact install](#force-artifact-install). The updated target artifact is returned, with the number of stale commands that were deleted.

A refused request is a 404, like an ID that names no enrolled device. A caller cannot learn which IDs exist.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/artifacts/b89d21a5-2bd3-4b06-b98e-25d405e5f0ea/force_install/
```

Response:

```json
{
  "target_artifact": {
    "id": 1443,
    "enrolled_device": 27,
    "artifact": "b89d21a5-2bd3-4b06-b98e-25d405e5f0ea",
    "artifact_version": "c9a4d15e-0e18-4c05-8f39-1f47f8f3ac2c",
    "version": 3,
    "status": "Failed",
    "extra_info": {"active": false, "valid": "invalid"},
    "installed_at": null,
    "os_version_at_install_time": null,
    "unique_install_identifier": "",
    "install_count": 0,
    "retry_count": 3,
    "max_retry_count": 5,
    "force_install_requested_at": "2026-08-25T10:12:13.297831",
    "created_at": "2026-08-20T09:14:47.183947",
    "updated_at": "2026-08-25T10:12:13.298004"
  },
  "deleted_command_count": 1
}
```

### `/api/mdm/devices/<int:pk>/block/`

 * method: `POST`
 * PBAC action: `MDM::Action::"blockEnrolledDevice"`

Blocks an enrolled device. Releases it from the MDM and denies further MDM enrollments. The device is notified, so that it connects and is released straight away instead of staying managed until its next check-in. A serialized device is returned.

A refused request is a 404, like an ID that names no enrolled device. A caller cannot learn which IDs exist.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/block/
```

Response:

```json
{
  "id": 27,
  "udid": "2A7F9BCE-9B52-4073-BE21-E419C85068E9",
  "serial_number": "012345678910",
  "name": "John’s Mac mini",
  "users": [
    {
      "id": 29,
      "enrollment_id": null,
      "user_id": "0D3E9724-6740-4115-BCC8-3045285AF8C5",
      "long_name": "John Smith",
      "short_name": "john",
      "declarative_management": true,
      "last_ip": "1.1.1.1",
      "last_seen_at": "2024-02-17T20:31:35.148923",
      "created_at": "2023-08-06T14:44:02.829422",
      "updated_at": "2024-02-17T20:31:35.149274"
    }
  ],
  "model": "Macmini8,1",
  "platform": "macOS",
  "os_version": "14.2.1",
  "build_version": "23C71",
  "apple_silicon": false,
  "cert_not_valid_after": "2024-08-05T14:44:01",
  "cert_att_serial_number": "012345678910",
  "cert_att_udid": "1111-2222-3333",
  "blueprint": 1,
  "awaiting_configuration": false,
  "declarative_management": true,
  "dep_enrollment": true,
  "user_enrollment": false,
  "user_approved_enrollment": true,
  "supervised": true,
  "bootstrap_token_escrowed": true,
  "filevault_enabled": true,
  "filevault_prk_escrowed": true,
  "recovery_password_escrowed": false,
  "admin_guid": null,
  "admin_shortname": null,
  "admin_password_escrowed": false,
  "activation_lock_manageable": true,
  "last_ip": "1.1.1.1",
  "last_seen_at": "2024-02-17T20:31:34.848107",
  "last_notified_at": "2024-03-27T20:44:21.751091",
  "checkout_at": null,
  "blocked_at": "2024-02-04T07:03:12.345678",
  "created_at": "2023-08-06T14:44:01.847058",
  "updated_at": "2024-02-04T07:03:12.456789",
}
```

### `/api/mdm/devices/<int:pk>/unblock/`

 * method: `POST`
 * PBAC action: `MDM::Action::"unblockEnrolledDevice"`

Unblocks an enrolled device. The device can enroll again. A serialized device is returned.

A refused request is a 404, like an ID that names no enrolled device.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/unblock/
```

Response:

```json
{
  "id": 27,
  "udid": "2A7F9BCE-9B52-4073-BE21-E419C85068E9",
  "serial_number": "012345678910",
  "name": "John’s Mac mini",
  "users": [
    {
      "id": 29,
      "enrollment_id": null,
      "user_id": "0D3E9724-6740-4115-BCC8-3045285AF8C5",
      "long_name": "John Smith",
      "short_name": "john",
      "declarative_management": true,
      "last_ip": "1.1.1.1",
      "last_seen_at": "2024-02-17T20:31:35.148923",
      "created_at": "2023-08-06T14:44:02.829422",
      "updated_at": "2024-02-17T20:31:35.149274"
    }
  ],
  "model": "Macmini8,1",
  "platform": "macOS",
  "os_version": "14.2.1",
  "build_version": "23C71",
  "apple_silicon": false,
  "cert_not_valid_after": "2024-08-05T14:44:01",
  "cert_att_serial_number": "012345678910",
  "cert_att_udid": "1111-2222-3333",
  "blueprint": 1,
  "awaiting_configuration": false,
  "declarative_management": true,
  "dep_enrollment": true,
  "user_enrollment": false,
  "user_approved_enrollment": true,
  "supervised": true,
  "bootstrap_token_escrowed": true,
  "filevault_enabled": true,
  "filevault_prk_escrowed": true,
  "recovery_password_escrowed": false,
  "admin_guid": null,
  "admin_shortname": null,
  "admin_password_escrowed": false,
  "activation_lock_manageable": true,
  "last_ip": "1.1.1.1",
  "last_seen_at": "2024-02-17T20:31:34.848107",
  "last_notified_at": "2024-03-27T20:44:21.751091",
  "checkout_at": null,
  "blocked_at": null,
  "created_at": "2023-08-06T14:44:01.847058",
  "updated_at": "2024-02-17T20:31:34.848262"
}
```

### `/api/mdm/devices/<int:pk>/erase/`

 * method: `POST`
 * PBAC action: `MDM::Action::"createDeviceCommand"`
 * arguments:
     * `disallow_proximity_setup`
     * `preserve_data_plan`
     * `pin`

Queues up an [EraseDevice](https://developer.apple.com/documentation/devicemanagement/erase_a_device) command for the device and notifies it.

On an Apple Silicon device, no arguments are required. For a T1 machine, the `pin` argument is required. For a mobile device, no `pin` can be set, but `disallow_proximity_setup` and `preserve_data_plan` are required.

A serialized device command is returned.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
  https://$ZTL_FQDN/api/mdm/devices/27/erase/
```

Response:

```json
{
  "id": 815,
  "uuid": "4ec709ba-542e-4adf-8002-7d782e9eae9e",
  "enrolled_device": 27,
  "name": "EraseDevice",
  "artifact_version": null,
  "artifact_operation": null,
  "not_before": null,
  "time": null,
  "result": null,
  "result_time": null,
  "status": null,
  "error_chain": null,
  "created_at": "2024-03-28T16:27:05.829954",
  "updated_at": "2024-03-28T16:27:05.829959"
}
```

### `/api/mdm/devices/<int:pk>/filevault_prk/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewFileVaultPRK"`

Returns the decrypted FileVault PRK for an MDM enrolled device.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/filevault_prk/
```

Response:

```json
{
  "id": 27,
  "serial_number": "012345678910",
  "filevault_prk": "0000-0000-0000-0000-0000-0000"
}
```

### `/api/mdm/devices/<int:pk>/device_lock_pin/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewDeviceLockPIN"`

Returns the device lock pin for an MDM enrolled device.


Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/device_lock_pin/
```

Response:

```json
{
  "id": 27,
  "serial_number": "012345678910",
  "device_lock_pin": "123456"
}
```

### `/api/mdm/devices/<int:pk>/lock/`

 * method: `POST`
 * PBAC action: `MDM::Action::"createDeviceCommand"`
 * arguments:
     * `message`
     * `phone_number`
     * `pin`

Queues up a [DeviceLock](https://developer.apple.com/documentation/devicemanagement/lock_a_device) command for the device and notifies it.

`pin` can only be set, and is required for macOS devices. `message` and `phone_number` are optional.

A serialized device command is returned.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"pin": "012345", "message": "This device is locked!", "phone_number": "+49000000000"}'
  https://$ZTL_FQDN/api/mdm/devices/27/lock/
```

Response:

```json
{
  "id": 815,
  "uuid": "4ec709ba-542e-4adf-8002-7d782e9eae9e",
  "enrolled_device": 27,
  "name": "DeviceLock",
  "artifact_version": null,
  "artifact_operation": null,
  "not_before": null,
  "time": null,
  "result": null,
  "result_time": null,
  "status": null,
  "error_chain": null,
  "created_at": "2024-03-28T16:27:05.829954",
  "updated_at": "2024-03-28T16:27:05.829959"
}
```

### `/api/mdm/devices/<int:pk>/recovery_password/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewRecoveryPassword"`

Returns the decrypted recovery lock or firmware password for an MDM enrolled device.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/devices/27/recovery_password/
```

Response:

```json
{
  "id": 27,
  "serial_number": "012345678910",
  "recovery_password": "000000000000"
}
```

### `/api/mdm/devices/<int:pk>/send_custom_command/`

 * method: `POST`
 * PBAC action: `MDM::Action::"createDeviceCommand"`
 * arguments:
     * `command`

Queues up a custom command for the device and notifies it.

`command` is the raw `Command` value of an MDM command serialized as a plist (the `<plist/>` encapsulation can be omitted).

A serialized device command is returned.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"command": "<dict><key>RequestType</key><string>EnableRemoteDesktop</string></dict>"}' \
  https://$ZTL_FQDN/api/mdm/devices/27/send_custom_command/ | python -m json.tool
```

Response:

```json
{
  "uuid": "4ec709ba-542e-4adf-8002-7d782e9eae9e",
  "enrolled_device": 27,
  "name": "CustomCommand",
  "artifact_version": null,
  "artifact_operation": null,
  "not_before": null,
  "time": null,
  "result": null,
  "result_time": null,
  "status": null,
  "error_chain": null,
  "created_at": "2024-03-28T16:27:05.829954",
  "updated_at": "2024-03-28T16:27:05.829959"
}
```

### `/api/mdm/devices/artifacts/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewDeviceArtifact"`
 * available filters:
     * `enrolled_device`
     * `artifact`
     * `status`
     * `force_install_requested`
 * pagination:
     * `limit` (max `500`, `50` by default)
     * `offset`

Use this endpoint to list the target artifacts of the enrolled devices: the install state of each artifact version on each device, with the install and retry counts. Filter on `enrolled_device` for the artifacts of one device, or on `artifact` and `status` to find the devices where an artifact is stuck, fleet wide.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/devices/artifacts/?enrolled_device=27&status=Failed"
```

Response:

```json
{
  "count": 1,
  "next": null,
  "previous": null,
  "results": [
    {
      "id": 1443,
      "enrolled_device": 27,
      "artifact": "b89d21a5-2bd3-4b06-b98e-25d405e5f0ea",
      "artifact_version": "c9a4d15e-0e18-4c05-8f39-1f47f8f3ac2c",
      "version": 3,
      "status": "Failed",
      "extra_info": {"active": false, "valid": "invalid"},
      "installed_at": null,
      "os_version_at_install_time": null,
      "unique_install_identifier": "",
      "install_count": 0,
      "retry_count": 2,
      "max_retry_count": 2,
      "force_install_requested_at": null,
      "created_at": "2026-08-20T09:14:47.183947",
      "updated_at": "2026-08-25T10:03:12.746519"
    }
  ]
}
```

### `/api/mdm/devices/commands/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewDeviceCommand"`
 * available filters:
     * `name`
     * `enrolled_device`

Fetches a list of MDM device commands.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/devices/commands/?name=SecurityInfo" | python -m json.tool
```

Response:

```json
{
    "count": 2,
    "next": null,
    "previous": null,
    "results": [
        {
            "uuid": "e2ff6623-b3c6-4d69-8065-ded674088d5a",
            "enrolled_device": 32,
            "name": "SecurityInfo",
            "artifact_version": null,
            "artifact_operation": null,
            "not_before": null,
            "time": "2024-11-22T21:38:47.051656",
            "result": null,
            "result_time": "2024-11-22T21:38:47.283399",
            "status": "Acknowledged",
            "error_chain": null,
            "created_at": "2024-10-27T14:36:07.027790",
            "updated_at": "2024-11-22T21:38:47.283567"
        },
        {
            "uuid": "4c7c4de6-0bb3-4b64-b1ef-d74910a73a7b",
            "enrolled_device": 31,
            "name": "SecurityInfo",
            "artifact_version": null,
            "artifact_operation": null,
            "not_before": null,
            "time": "2024-07-01T13:30:03.016001",
            "result": null,
            "result_time": "2024-07-01T13:30:03.313209",
            "status": "Acknowledged",
            "error_chain": null,
            "created_at": "2024-07-01T13:30:03.016245",
            "updated_at": "2024-07-01T13:30:03.313332"
        }
    ]
}
```

### `/api/mdm/devices/commands/<uuid.uuid>/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewDeviceCommand"`

Fetches one MDM device command.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/devices/commands/e2ff6623-b3c6-4d69-8065-ded674088d51/" | python -m json.tool
```

Response:

```json
{
    "uuid": "e2ff6623-b3c6-4d69-8065-ded674088d51",
    "enrolled_device": 32,
    "name": "SecurityInfo",
    "artifact_version": null,
    "artifact_operation": null,
    "not_before": null,
    "time": "2024-11-22T21:38:47.051656",
    "result": null,
    "result_time": "2024-11-22T21:38:47.283399",
    "status": "Acknowledged",
    "error_chain": null,
    "created_at": "2024-10-27T14:36:07.027790",
    "updated_at": "2024-11-22T21:38:47.283567"
}
```

 * method: `DELETE`
 * PBAC action: `MDM::Action::"deleteDeviceCommand"`

Deletes a queued MDM device command.

Example:

```bash
curl -XDELETE -v \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/devices/commands/e2ff6623-b3c6-4d69-8065-ded674088d51/"
```

Response: HTTP 204 No Content


### `/api/mdm/locations/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewLocation"`
 * available filters:
     * `name`
     * `organization_name`
 * pagination:
    * `limit` (max `500`, `50` by default)
    * `offset`

Fetches the list of Apps / Books locations.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/locations/ \
  | python3 -m json.tool
```

Result:

```json
{
    "count": 1,
    "next": null,
    "previous": null,
    "results": [
        {
            "id": 388,
            "server_token_expiration_date": "2050-01-01T00:00:00",
            "organization_name": "Organization name",
            "name": "Location name",
            "country_code": "DE",
            "library_uid": "1dc05825-af1d-422a-9b26-72a2f8c2aae5",
            "platform": "enterprisestore",
            "website_url": "https://business.apple.com",
            "mdm_info_id": "f42d9d70-d304-4ac1-83db-b045fa4bc623",
            "created_at": "2024-03-28T17:58:15.948083",
            "updated_at": "2024-03-28T17:58:15.948088"
        }
    ]
}
```

### `/api/mdm/location_assets/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewLocationAsset"`
 * available filters:
     * `adam_id`
     * `pricing_param`
     * `location_id`
 * pagination:
    * `limit` (max `500`, `50` by default)
    * `offset`

Fetches the list of Apps / Books location assets.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/location_assets/?location_id=749" \
  | python3 -m json.tool
```

Result:

```json
{
    "count": 1,
    "next": null,
    "previous": null,
    "results": [
        {
            "id": 414,
            "assigned_count": 0,
            "available_count": 0,
            "retired_count": 0,
            "total_count": 0,
            "created_at": "2024-03-28T19:15:58.212233",
            "updated_at": "2024-03-28T19:15:58.212237",
            "location": 749,
            "asset": 489
        }
    ]
}
```

### `/api/mdm/software_updates/sync/`

 * method: `POST`
 * PBAC action:
    * `MDM::Action::"createSoftwareUpdate"`
    * `MDM::Action::"updateSoftwareUpdate"`
    * `MDM::Action::"deleteSoftwareUpdate"`

Use this endpoint to trigger a Software Updates sync.

Example:

```bash
curl -XPOST \
  -H "Authorization: Token $ZTL_API_TOKEN" \
  https://$ZTL_FQDN/api/mdm/software_updates/sync/ \
  | python3 -m json.tool
```

Response:

```json
{
  "task_id": "b1512b8d-1e17-4181-a1c3-93a7243fddd4",
  "task_result_url": "/api/task_result/b1512b8d-1e17-4181-a1c3-93a7243fddd4/"
}
```

### `/api/mdm/users/artifacts/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewUserArtifact"`
 * available filters:
     * `enrolled_user`
     * `artifact`
     * `status`
     * `force_install_requested`
 * pagination:
     * `limit` (max `500`, `50` by default)
     * `offset`

Use this endpoint to list the target artifacts of the enrolled users. Same response format as the [enrolled device endpoint](#apimdmdevicesartifacts), with an `enrolled_user` attribute instead of `enrolled_device`.

### `/api/mdm/users/<int:pk>/artifacts/<uuid:artifact_pk>/force_install/`

 * method: `POST`
 * PBAC action: `MDM::Action::"forceInstallArtifact"`

Use this endpoint to force the install of an artifact on an enrolled user. Same behavior, refusals included, and response format as the [enrolled device endpoint](#apimdmdevicesintpkartifactsuuidartifact_pkforce_install).

### `/api/mdm/users/commands/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewUserCommand"`
 * available filters:
     * `name`
     * `enrolled_user`

Fetches a list of MDM user commands.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/users/commands/?name=InstallProfile" | python -m json.tool
```

Response:

```json
{
    "count": 2,
    "next": null,
    "previous": null,
    "results": [
        {
            "uuid": "c9e3829e-ce6a-4ee2-a286-4b83b574d04a",
            "enrolled_user": 24,
            "name": "InstallProfile",
            "artifact_version": "fe4ed451-ad0b-4f32-8ff6-25614368bdb1",
            "artifact_operation": "Installation",
            "not_before": null,
            "time": "2022-08-26T14:46:46.635801",
            "result": null,
            "result_time": "2022-08-26T14:46:48.906815",
            "status": "Acknowledged",
            "error_chain": null,
            "created_at": "2022-08-26T14:46:46.636222",
            "updated_at": "2022-08-26T14:46:48.906948"
        },
        {
            "uuid": "c0c4c26f-1d97-41cc-b82d-ef65824cdeb8",
            "enrolled_user": 23,
            "name": "InstallProfile",
            "artifact_version": "fe4ed451-ad0b-4f32-8ff6-25614368bdb1",
            "artifact_operation": "Installation",
            "not_before": null,
            "time": "2022-08-26T14:42:56.311863",
            "result": null,
            "result_time": "2022-08-26T14:42:58.413435",
            "status": "Acknowledged",
            "error_chain": null,
            "created_at": "2022-08-26T14:42:56.312212",
            "updated_at": "2022-08-26T14:42:58.413625"
        }
    ]
}
```

### `/api/mdm/users/commands/<uuid.uuid>/`

 * method: `GET`
 * PBAC action: `MDM::Action::"viewUserCommand"`

Fetches one MDM user command.

Example:

```bash
curl -H "Authorization: Token $ZTL_API_TOKEN" \
  "https://$ZTL_FQDN/api/mdm/users/commands/c0c4c26f-1d97-41cc-b82d-ef65824cdeb8/" | python -m json.tool
```

Response:

```json
{
    "uuid": "c0c4c26f-1d97-41cc-b82d-ef65824cdeb8",
    "enrolled_user": 23,
    "name": "InstallProfile",
    "artifact_version": "fe4ed451-ad0b-4f32-8ff6-25614368bdb1",
    "artifact_operation": "Installation",
    "not_before": null,
    "time": "2022-08-26T14:42:56.311863",
    "result": null,
    "result_time": "2022-08-26T14:42:58.413435",
    "status": "Acknowledged",
    "error_chain": null,
    "created_at": "2022-08-26T14:42:56.312212",
    "updated_at": "2022-08-26T14:42:58.413625"
}
```
