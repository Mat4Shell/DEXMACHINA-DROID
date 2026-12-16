<!-- Generated from crates/droid-manifest/src/rules.rs and crates/droid-report/src/convert.rs by `cargo test -p droid-cli --test findings_catalog -- --ignored`. Do not edit by hand. -->

# Finding catalog

A finding is what DROID's report presents to the analyst: an identifier, a severity, a title, an explanation of what was found, the evidence of where it was found, a recommendation and references to public catalogs. This catalog lists the rules that produce findings, and explains how the anomalies and errors of the readers become findings. It is generated from the source code and is not meant to be edited by hand: after a change to the rules, regenerate it by running `cargo test -p droid-cli --test findings_catalog -- --ignored` from the root of the repository; the continuous integration regenerates it for every pull request and fails if the result differs from the committed file.

Findings come from three sources. Rules interpret the content of the application the way Android interprets it, starting with the manifest as the package installer reads it: which element and which attribute it reads, with which lookup, which default it applies and how that default depends on the target SDK version. Anomalies are the constructions that DROID's readers report, listed with their meaning in the [anomaly catalog](anomalies.md). Errors are what prevented a reader from reading a file or a part of it, including the resource limits that protect the analysis.

Each finding has a stable identifier, never renamed nor reused. A rule's identifier starts with the area it analyzes, such as `manifest.`; the identifiers under `manifest.error.` are reserved for errors. A finding made of an anomaly or of an error takes its code as identifier, such as `zip.entry.duplicate_name` or `zip.limit.entries`.

The severity takes one of five values: `critical` for a known vulnerability or a weakness that is directly exploitable, `high` for a weakness that is likely exploitable or a construction that shows Android something different from what analysis tools see, `medium` for a weakness that needs specific conditions or a construction that deserves a review, `low` for a hardening issue with a limited effect, and `info` for context with no direct risk. Each rule has a default severity, which a finding can adjust to its context, for instance for the kind of component concerned, and its message then says why.

Some values that a rule needs are references to resources, which Android resolves through the resource table of the application. DROID resolves them the way the package installer does, for every version of Android from the minimum SDK version of the application to the reference, with and without the flagged resources of the table. A reference that gives the same value in all of them is resolved: the finding lists it under `resolved` with its value. Otherwise, because the package has no resource table, because the reference points to the framework, to a shared library or to a missing resource, because its value depends on the version of Android or on flags, or because the resolutions of the manifest spent their budget of lookups, the rule is evaluated for every value the reference could have; if one of them triggers it, the finding is reported with the severity of that worst case, marked as incomplete, with the attribute, the resource identifier it depends on, a stable code that says why it is not resolved and, when they differ, the values it takes. A string that varies with the configuration, such as a translated string, is read as no value by the accessor that the installer uses for names, which the resolved value then says. An element that Android reads only when a feature flag is enabled on the device is evaluated as present, and its feature flags are listed in the evidence.

The same holds for a string of the manifest that the reader leaves undecoded, its limit on the strings it decodes being reached: Android reads it, DROID does not know it, and a rule that needs it is evaluated for every value it could have, with the code `undecoded_string` and the index of the string in place of a resource identifier. A name of an element or of an attribute, however, is never left unknown: the reader reads it far enough to tell whether it is one of the names that the package parser compares, so that no element nor attribute that Android reads is missing from the evaluation. A file cannot hide a finding by making the reader reach its limits: at worst, the finding is reported as incomplete.

The JSON report has the format `dexmachina-droid-report`, version 1. Adding a field or a value does not change the version; removing, renaming or changing the meaning of a field increments it. The findings are sorted by severity, then by identifier and location, and the report holds neither dates nor absolute paths, so that two analyses of the same file produce the same bytes. The text report is meant for people, and its layout may change. Both escape every control character and every character that changes the direction of text, which an analyzed file could otherwise use to send escape sequences to a terminal or to disguise a value.

A small file must not make the report disproportionate. The report keeps at most 256 findings of each rule and counts the others, and informational anomalies of the same kind and component are grouped into one finding, which lists up to 64 of their occurrences and counts them all.

## Anomalies and errors

Every anomaly and every error becomes a finding, whose severity depends on its source and on the impact of the anomaly:

| Source | Severity |
| :- | :- |
| Anomaly that carries a known vulnerability (CVE) | `critical`, whatever its impact |
| Anomaly of impact `input_rejected` | `medium` |
| Anomaly of impact `item_rejected` | `medium` |
| Anomaly of impact `divergence` | `high` |
| Anomaly of impact `suspicious` | `medium` |
| Anomaly of impact `informational` | `info` |
| Error, resource limits included | `medium` |

## Rules on the manifest

| Identifier | Title | Default severity |
| :- | :- | :- |
| [`manifest.component.exported_unprotected`](#manifestcomponentexported_unprotected) | Exported component without permission | `medium` |
| [`manifest.component.exported_weak_permission`](#manifestcomponentexported_weak_permission) | Exported component protected by a weak permission | `low` |
| [`manifest.provider.grant_uri_permissions`](#manifestprovidergrant_uri_permissions) | Content provider granting URI permissions | `info` |
| [`manifest.application.debuggable`](#manifestapplicationdebuggable) | Debuggable application | `high` |
| [`manifest.application.test_only`](#manifestapplicationtest_only) | Test-only application | `low` |
| [`manifest.application.backup_allowed`](#manifestapplicationbackup_allowed) | Backup allowed | `low` |
| [`manifest.network.cleartext_permitted`](#manifestnetworkcleartext_permitted) | Cleartext traffic permitted | `medium` |
| [`manifest.network.security_config`](#manifestnetworksecurity_config) | Network security configuration declared | `info` |
| [`manifest.intent.deep_link`](#manifestintentdeep_link) | Deep link with a custom scheme | `low` |
| [`manifest.intent.unverified_app_link`](#manifestintentunverified_app_link) | Web link without verification | `medium` |
| [`manifest.intent.verified_app_link`](#manifestintentverified_app_link) | Verified web link | `info` |
| [`manifest.permission.requested_dangerous`](#manifestpermissionrequested_dangerous) | Dangerous permissions requested | `low` |
| [`manifest.permission.requested_special_access`](#manifestpermissionrequested_special_access) | Special access permissions requested | `medium` |
| [`manifest.permission.requested_signature`](#manifestpermissionrequested_signature) | Signature permissions requested | `info` |
| [`manifest.permission.requested_normal`](#manifestpermissionrequested_normal) | Normal permissions requested | `info` |
| [`manifest.permission.requested_undeclared`](#manifestpermissionrequested_undeclared) | Permissions requested from other packages | `info` |
| [`manifest.permission.weak_protection_level`](#manifestpermissionweak_protection_level) | Custom permission with a weak protection level | `medium` |
| [`manifest.task.foreign_affinity`](#manifesttaskforeign_affinity) | Task affinity of another package | `low` |
| [`manifest.task.hijackable_launch_mode`](#manifesttaskhijackable_launch_mode) | singleTask activity with a task affinity | `info` |
| [`manifest.sdk.uses_sdk_after_application`](#manifestsdkuses_sdk_after_application) | Target SDK version set after the application element | `high` |
| [`manifest.value.non_canonical_boolean`](#manifestvaluenon_canonical_boolean) | Boolean attribute written as a string | `high` |

### `manifest.component.exported_unprotected`

**Exported component without permission**. Default severity: `medium`.

The component is exported, so that any application on the device can start it, bind to it, send it a broadcast or query it, and no permission restricts who can. Android exports a component when android:exported says so, or, for an activity, an activity alias, a service or a receiver without that attribute, when it has an intent filter (which Android refuses from a target SDK version of 31 on); a content provider without the attribute is exported when the target SDK version is below 17. The severity depends on the kind of component: high for a content provider, whose data any application can then read or write, medium for a service or a receiver, low for a receiver whose intent filters only declare broadcasts that the framework protects (only the system can send them, although any application can still send the receiver an explicit broadcast with another action), low for an activity, and info for the activity that the launcher starts, which is exported by design.

Recommendation: Set android:exported="false" on every component that other applications do not need to reach. For the others, require a permission with a signature protection level, or check the caller in the code, and treat every input they receive as untrusted.

References: OWASP MASVS `MASVS-PLATFORM-1`, `MASVS-AUTH-1`; OWASP MASTG `MASTG-TEST-0355`, `MASTG-TEST-0357`, `MASTG-TEST-0364`, `MASTG-TEST-0365`, `MASTG-TEST-0366`; OWASP MASWE `MASWE-0018`.

### `manifest.component.exported_weak_permission`

**Exported component protected by a weak permission**. Default severity: `low`.

The component is exported and requires a permission, but other applications can obtain that permission: its protection level is normal (granted to any application that asks), dangerous or a special access (granted by the user), or no package declares it, neither the application nor the framework, so that the first application installed that declares it decides its protection level. A component of an activity, a receiver or a service without a permission of its own takes that of the application element; an activity alias does not.

Recommendation: Protect the component with a permission whose protection level is signature, declared by the application itself, or check the caller in the code.

References: OWASP MASVS `MASVS-PLATFORM-1`, `MASVS-AUTH-1`; OWASP MASTG `MASTG-TEST-0355`, `MASTG-TEST-0357`, `MASTG-TEST-0364`, `MASTG-TEST-0365`, `MASTG-TEST-0366`; OWASP MASWE `MASWE-0018`.

### `manifest.provider.grant_uri_permissions`

**Content provider granting URI permissions**. Default severity: `info`.

The content provider lets the application grant other applications temporary access to its URIs, with android:grantUriPermissions or grant-uri-permission elements. This is how a FileProvider shares files, and it is the expected configuration for a provider that is not exported. The access is granted through intents that carry URI permission flags: an application that forwards an intent it received, or builds one from untrusted data, can grant access to any URI of the provider. The severity is medium when the provider is also exported. No OWASP test or weakness covers URI permission grants.

Recommendation: Limit the paths that the provider serves to what must be shared, check every intent that carries URI permission flags before sending it, and do not export the provider.

References: none.

### `manifest.application.debuggable`

**Debuggable application**. Default severity: `high`.

android:debuggable is true: a debugger can attach to the application on any device, and its data can be read with run-as, which exposes its code and its secrets to whoever controls a device where it is installed.

Recommendation: Build release packages with android:debuggable set to false, which the release build types of the Android build tools do by default.

References: OWASP MASVS `MASVS-RESILIENCE-4`; OWASP MASTG `MASTG-TEST-0226`; OWASP MASWE `MASWE-0063`.

### `manifest.application.test_only`

**Test-only application**. Default severity: `low`.

android:testOnly is true: the package installer refuses the package unless the installation explicitly allows test packages (adb install -t), and a test-only package is exempt from the minimum target SDK version that Android enforces. A package distributed to users is not expected to carry it.

Recommendation: Distribute packages built without android:testOnly.

References: OWASP MASVS `MASVS-RESILIENCE-3`; OWASP MASWE `MASWE-0061`.

### `manifest.application.backup_allowed`

**Backup allowed**. Default severity: `low`.

android:allowBackup is true, which is its default value: the backup service copies the data of the application to the cloud backup and to device-to-device transfers, subject to the rules of android:fullBackupContent and android:dataExtractionRules. Data restored on another device, or extracted from a backup, leaves the protection of the application sandbox. The severity is info when backup rules are declared, which DROID does not read yet.

Recommendation: Set android:allowBackup to false if the application does not need backups, or exclude sensitive files with backup rules (android:dataExtractionRules from Android 12 on, android:fullBackupContent before).

References: OWASP MASVS `MASVS-STORAGE-2`; OWASP MASTG `MASTG-TEST-0216`, `MASTG-TEST-0262`; OWASP MASWE `MASWE-0006`.

### `manifest.network.cleartext_permitted`

**Cleartext traffic permitted**. Default severity: `medium`.

Without a network security configuration, the platform allows cleartext traffic (HTTP and other unencrypted protocols through the platform's network stack) when android:usesCleartextTraffic is true, which is its default value when the target SDK version known to the package parser at the application element is below 28. Traffic that is not encrypted can be read and modified on the network.

Recommendation: Set android:usesCleartextTraffic to false, or declare a network security configuration that forbids cleartext traffic, with exceptions only for the domains that require it.

References: OWASP MASVS `MASVS-NETWORK-1`; OWASP MASTG `MASTG-TEST-0235`; OWASP MASWE `MASWE-0026`.

### `manifest.network.security_config`

**Network security configuration declared**. Default severity: `info`.

android:networkSecurityConfig names a resource that defines the network security configuration of the application: whether cleartext traffic is permitted, which certificate authorities are trusted (including those the user adds), and which certificates are pinned. When it is declared, it alone decides, and android:usesCleartextTraffic is ignored. DROID resolves the resource through the resource table to the path of its XML file, in every configuration of the table, since the application reads it with the configuration of the device; the content of the file is not read yet.

Recommendation: Review the configuration: cleartext traffic, trust in user certificate authorities, debug overrides and pins.

References: OWASP MASVS `MASVS-NETWORK-1`; OWASP MASTG `MASTG-TEST-0235`, `MASTG-TEST-0242`, `MASTG-TEST-0286`; OWASP MASWE `MASWE-0026`, `MASWE-0027`.

### `manifest.intent.deep_link`

**Deep link with a custom scheme**. Default severity: `low`.

An exported activity has an intent filter with the VIEW action, the BROWSABLE category and a custom URI scheme: any web page or application can start it with a URI of its choice, and any other application can declare the same scheme, so that the system may let it receive the links instead.

Recommendation: Validate every part of the URI the activity receives before acting on it, and prefer verified Android App Links (http or https with android:autoVerify) for links that carry sensitive data.

References: OWASP MASVS `MASVS-PLATFORM-1`; OWASP MASTG `MASTG-TEST-0394`; OWASP MASWE `MASWE-0029`.

### `manifest.intent.unverified_app_link`

**Web link without verification**. Default severity: `medium`.

An exported activity handles http or https links (VIEW action, BROWSABLE category) in an intent filter that Android does not verify: android:autoVerify is not true, or the filter also declares a scheme that is not http or https, in which case Android does not verify it either. Without verification, the application does not prove that it owns the domain, and another application can declare the same links.

Recommendation: Set android:autoVerify="true" on intent filters that handle web links, keep their schemes to http and https, and publish the Digital Asset Links file of each domain.

References: OWASP MASVS `MASVS-PLATFORM-1`; OWASP MASTG `MASTG-TEST-0393`; OWASP MASWE `MASWE-0029`.

### `manifest.intent.verified_app_link`

**Verified web link**. Default severity: `info`.

An exported activity handles http or https links in an intent filter that Android verifies (android:autoVerify with only web schemes). Verification succeeds only if the Digital Asset Links file of each domain names the application, which a static analysis cannot check.

Recommendation: Check that each domain publishes a Digital Asset Links file for the application, and validate the URIs the activity receives.

References: OWASP MASVS `MASVS-PLATFORM-1`; OWASP MASTG `MASTG-TEST-0393`; OWASP MASWE `MASWE-0029`.

### `manifest.permission.requested_dangerous`

**Dangerous permissions requested**. Default severity: `low`.

The application requests permissions that the framework declares with the dangerous protection level: the user grants them at runtime, and they give access to private data or sensitive device features.

Recommendation: Request only the permissions the application needs, and check that each one matches a documented feature.

References: OWASP MASVS `MASVS-PRIVACY-1`; OWASP MASTG `MASTG-TEST-0254`; OWASP MASWE `MASWE-0066`.

### `manifest.permission.requested_special_access`

**Special access permissions requested**. Default severity: `medium`.

The application requests permissions that the framework declares as special accesses (appop): the user grants them in the system settings, and they give powerful capabilities, such as drawing over other applications, installing packages or managing all files, often abused by malicious applications.

Recommendation: Request only the permissions the application needs, and check that each one matches a documented feature.

References: OWASP MASVS `MASVS-PRIVACY-1`; OWASP MASTG `MASTG-TEST-0254`; OWASP MASWE `MASWE-0066`.

### `manifest.permission.requested_signature`

**Signature permissions requested**. Default severity: `info`.

The application requests permissions that the framework declares with a signature or internal protection level: Android grants them only to applications signed with the platform key or holding a privileged status or a role, never to an ordinary application. Requesting them suggests a system application, or an application that expects to be installed with privileges.

Recommendation: Request only the permissions the application needs, and check that each one matches a documented feature.

References: OWASP MASVS `MASVS-PRIVACY-1`; OWASP MASTG `MASTG-TEST-0254`; OWASP MASWE `MASWE-0066`.

### `manifest.permission.requested_normal`

**Normal permissions requested**. Default severity: `info`.

The application requests permissions that the framework declares with the normal protection level, granted at install time without asking the user.

Recommendation: Request only the permissions the application needs, and check that each one matches a documented feature.

References: OWASP MASVS `MASVS-PRIVACY-1`; OWASP MASTG `MASTG-TEST-0254`; OWASP MASWE `MASWE-0066`.

### `manifest.permission.requested_undeclared`

**Permissions requested from other packages**. Default severity: `info`.

The application requests permissions that neither the framework nor the application declares: other applications declare them, such as the services of a vendor or of an application suite, and their protection level depends on which package declares them on the device.

Recommendation: Request only the permissions the application needs, and check that each one matches a documented feature.

References: OWASP MASVS `MASVS-PRIVACY-1`; OWASP MASTG `MASTG-TEST-0254`; OWASP MASWE `MASWE-0066`.

### `manifest.permission.weak_protection_level`

**Custom permission with a weak protection level**. Default severity: `medium`.

The application declares a permission whose protection level lets any application obtain it: normal, the default when android:protectionLevel is absent, grants it to any application that requests it, and dangerous lets the user grant it to any application. A component protected by such a permission is reachable by any application. The severity is low when no component of the application uses it.

Recommendation: Declare permissions that protect components with the signature protection level, so that only applications signed with the same key obtain them.

References: OWASP MASVS `MASVS-PLATFORM-1`, `MASVS-AUTH-1`; OWASP MASWE `MASWE-0018`.

### `manifest.task.foreign_affinity`

**Task affinity of another package**. Default severity: `low`.

The task affinity of the application or of an activity is a name outside the package of the application. Android places activities in the task of their affinity: an affinity equal to another package name lets the activity join, or with android:allowTaskReparenting move into, the tasks of that application, which is how task hijacking attacks (such as StrandHogg) display a fake screen in place of a legitimate application. Libraries also use affinities of their own to isolate an activity, so the severity is low, and high with android:allowTaskReparenting, the combination that moves the activity into the other task. An affinity that starts with a dot, which Android keeps as written, cannot name a package and is not reported. No OWASP test covers task hijacking.

Recommendation: Leave the task affinity to its default, the package name, or set it to an empty string; an affinity outside the package is rarely legitimate and deserves a review of what the activity displays.

References: none.

### `manifest.task.hijackable_launch_mode`

**singleTask activity with a task affinity**. Default severity: `info`.

The activity is launched in singleTask mode and keeps a task affinity: Android starts it in an existing task with the same affinity when there is one. A malicious application that declares the same affinity can prepare such a task, so that the activity opens on top of the attacker's screens, which then appear to belong to the application (task hijacking, documented in public research since 2015). Most applications launch their main activity this way with the default affinity, so the finding is info; when the affinity of the activity is itself one that another package could own, it takes the severity of the task affinity rule (low, or high with android:allowTaskReparenting). No OWASP test covers task hijacking.

Recommendation: Set android:taskAffinity="" on activities that do not need to share a task, or use a launch mode that does not look tasks up by affinity.

References: none.

### `manifest.sdk.uses_sdk_after_application`

**Target SDK version set after the application element**. Default severity: `high`.

The package parser reads the children of the manifest in document order, and the target SDK version is 0 until it reads uses-sdk. The application element and its components are read with the version known at that point, so that a uses-sdk placed after them leaves every default that depends on the target SDK version computed for another version than the one the package declares: content providers without android:exported are exported below 17, cleartext traffic is permitted below 28, hardware acceleration starts at 14, resizeable activities at 24, audio playback capture at 29 and the predictive back callback above 35, legacy external storage is requested below 29, activities are limited to an aspect ratio of 1.86 below 26, and references given as task affinity or process name are ignored below 8. When at least one of these defaults applies and differs between the two versions, tools that take the target SDK version from uses-sdk wherever it stands compute other defaults than Android: this is a divergence, and the severity is high, as for the anomalies of that impact; the evidence lists the defaults that change. When none of them changes, as for old applications whose declared version is below every threshold that applies, Android reads the application as the package declares it, and the finding is info. The build tools place uses-sdk first, so this order is the mark of a manifest written or modified by hand.

Recommendation: Analyze the components and the application with the target SDK version the parser knows when it reads them, which the other findings of this report do, and examine why the manifest was reordered.

References: none.

### `manifest.value.non_canonical_boolean`

**Boolean attribute written as a string**. Default severity: `high`.

A boolean attribute that the package parser reads, such as android:exported or android:debuggable, is written as a string instead of a typed boolean, which no build tool writes. Android reads it with TypedArray.getBoolean, which returns true only for the strings "1", "true" and "TRUE", false for any other non-empty string, including "True" or "yes", and the default of the attribute for an empty string; a string value also counts as a value, so that a component with android:exported="yes" is not exported implicitly by its intent filters. When a reader that ignores case or accepts the usual spellings reads another value than Android, the finding is a divergence, of high severity like the anomalies of that impact; otherwise it is a suspicious construction, of medium severity.

Recommendation: Read the attribute as Android does, as the other findings of this report do, and do not trust tools that interpret the string differently.

References: none.
