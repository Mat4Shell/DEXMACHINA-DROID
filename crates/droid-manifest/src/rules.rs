// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Security rules on the manifest, evaluated on its semantic model.
//!
//! Every rule describes the configuration as the package installer
//! interprets it. When a value the rule needs is a reference to a resource,
//! which DROID cannot resolve before reading the resource table, the rule is
//! evaluated for every value the reference could have: if one of them
//! triggers it, the finding is reported, with the severity of that worst case
//! and the unresolved reference.

use std::collections::HashSet;

use droid_report::convert::ElementPaths;
use droid_report::{Evidence, Finding, References, Resolved, Rule, Severity, Unresolved};

use crate::model::{
    Component, ComponentKind, ConfigFiles, DeclaredPermission, ExportReason, IntentFilter,
    LAUNCH_SINGLE_TASK, Location, ManifestModel, SdkDefault,
};
use crate::permissions::{Category, Declaration, Declared, is_protected_broadcast};
use crate::value::{Pending, Read, Val};

/// Values listed in the evidence of one finding, at most.
pub const MAX_DETAILS: usize = 64;

const IPC_MASVS: &[&str] = &["MASVS-PLATFORM-1", "MASVS-AUTH-1"];
const IPC_MASWE: &[&str] = &["MASWE-0018"];
const ACTIVITY_MASTG: &[&str] = &["MASTG-TEST-0364"];
const SERVICE_MASTG: &[&str] = &["MASTG-TEST-0365"];
const RECEIVER_MASTG: &[&str] = &["MASTG-TEST-0366"];
const PROVIDER_MASTG: &[&str] = &["MASTG-TEST-0355", "MASTG-TEST-0357"];
const ALL_COMPONENT_MASTG: &[&str] = &[
    "MASTG-TEST-0355",
    "MASTG-TEST-0357",
    "MASTG-TEST-0364",
    "MASTG-TEST-0365",
    "MASTG-TEST-0366",
];

/// An exported component that no permission protects.
pub const EXPORTED_UNPROTECTED: Rule = Rule {
    id: "manifest.component.exported_unprotected",
    title: "Exported component without permission",
    severity: Severity::Medium,
    description: "The component is exported, so that any application on the device can start \
        it, bind to it, send it a broadcast or query it, and no permission restricts who can. \
        Android exports a component when android:exported says so, or, for an activity, an \
        activity alias, a service or a receiver without that attribute, when it has an intent \
        filter (which Android refuses from a target SDK version of 31 on); a content provider \
        without the attribute is exported when the target SDK version is below 17. The severity \
        depends on the kind of component: high for a content provider, whose data any \
        application can then read or write, medium for a service or a receiver, low for a \
        receiver whose intent filters only declare broadcasts that the framework protects (only \
        the system can send them, although any application can still send the receiver an \
        explicit broadcast with another action), low for an activity, and info for the activity that the launcher starts, which is exported by \
        design.",
    recommendation: "Set android:exported=\"false\" on every component that other applications \
        do not need to reach. For the others, require a permission with a signature protection \
        level, or check the caller in the code, and treat every input they receive as untrusted.",
    references: References {
        masvs: IPC_MASVS,
        mastg: ALL_COMPONENT_MASTG,
        maswe: IPC_MASWE,
        cve: &[],
    },
};

/// An exported component protected by a permission that other applications
/// can obtain.
pub const EXPORTED_WEAK_PERMISSION: Rule = Rule {
    id: "manifest.component.exported_weak_permission",
    title: "Exported component protected by a weak permission",
    severity: Severity::Low,
    description: "The component is exported and requires a permission, but other applications \
        can obtain that permission: its protection level is normal (granted to any application \
        that asks), dangerous or a special access (granted by the user), or no package declares \
        it, neither the application nor the framework, so that the first application installed \
        that declares it decides its protection level. A component of an activity, a receiver or \
        a service without a permission of its own takes that of the application element; an \
        activity alias does not.",
    recommendation: "Protect the component with a permission whose protection level is \
        signature, declared by the application itself, or check the caller in the code.",
    references: References {
        masvs: IPC_MASVS,
        mastg: ALL_COMPONENT_MASTG,
        maswe: IPC_MASWE,
        cve: &[],
    },
};

/// A content provider that grants URI permissions.
pub const GRANT_URI_PERMISSIONS: Rule = Rule {
    id: "manifest.provider.grant_uri_permissions",
    title: "Content provider granting URI permissions",
    severity: Severity::Info,
    description: "The content provider lets the application grant other applications temporary \
        access to its URIs, with android:grantUriPermissions or grant-uri-permission elements. \
        This is how a FileProvider shares files, and it is the expected configuration for a \
        provider that is not exported. The access is granted through intents that carry URI \
        permission flags: an application that forwards an intent it received, or builds one \
        from untrusted data, can grant access to any URI of the provider. The severity is \
        medium when the provider is also exported. No OWASP test or weakness covers URI \
        permission grants.",
    recommendation: "Limit the paths that the provider serves to what must be shared, check \
        every intent that carries URI permission flags before sending it, and do not export the \
        provider.",
    references: References::NONE,
};

/// A debuggable application.
pub const DEBUGGABLE: Rule = Rule {
    id: "manifest.application.debuggable",
    title: "Debuggable application",
    severity: Severity::High,
    description: "android:debuggable is true: a debugger can attach to the application on any \
        device, and its data can be read with run-as, which exposes its code and its secrets to \
        whoever controls a device where it is installed.",
    recommendation: "Build release packages with android:debuggable set to false, which the \
        release build types of the Android build tools do by default.",
    references: References {
        masvs: &["MASVS-RESILIENCE-4"],
        mastg: &["MASTG-TEST-0226"],
        maswe: &["MASWE-0063"],
        cve: &[],
    },
};

/// An application marked as a test package.
pub const TEST_ONLY: Rule = Rule {
    id: "manifest.application.test_only",
    title: "Test-only application",
    severity: Severity::Low,
    description: "android:testOnly is true: the package installer refuses the package unless the \
        installation explicitly allows test packages (adb install -t), and a test-only package \
        is exempt from the minimum target SDK version that Android enforces. A package \
        distributed to users is not expected to carry it.",
    recommendation: "Distribute packages built without android:testOnly.",
    references: References {
        masvs: &["MASVS-RESILIENCE-3"],
        mastg: &[],
        maswe: &["MASWE-0061"],
        cve: &[],
    },
};

/// An application whose data the backup service can copy.
pub const BACKUP_ALLOWED: Rule = Rule {
    id: "manifest.application.backup_allowed",
    title: "Backup allowed",
    severity: Severity::Low,
    description: "android:allowBackup is true, which is its default value: the backup service \
        copies the data of the application to the cloud backup and to device-to-device \
        transfers, subject to the rules of android:fullBackupContent and \
        android:dataExtractionRules. Data restored on another device, or extracted from a \
        backup, leaves the protection of the application sandbox. The severity is info when \
        backup rules are declared, which DROID does not read yet.",
    recommendation: "Set android:allowBackup to false if the application does not need backups, \
        or exclude sensitive files with backup rules (android:dataExtractionRules from Android \
        12 on, android:fullBackupContent before).",
    references: References {
        masvs: &["MASVS-STORAGE-2"],
        mastg: &["MASTG-TEST-0216", "MASTG-TEST-0262"],
        maswe: &["MASWE-0006"],
        cve: &[],
    },
};

/// An application allowed to send cleartext traffic.
pub const CLEARTEXT_PERMITTED: Rule = Rule {
    id: "manifest.network.cleartext_permitted",
    title: "Cleartext traffic permitted",
    severity: Severity::Medium,
    description: "Without a network security configuration, the platform allows cleartext \
        traffic (HTTP and other unencrypted protocols through the platform's network stack) when \
        android:usesCleartextTraffic is true, which is its default value when the target SDK \
        version known to the package parser at the application element is below 28. Traffic \
        that is not encrypted can be read and modified on the network.",
    recommendation: "Set android:usesCleartextTraffic to false, or declare a network security \
        configuration that forbids cleartext traffic, with exceptions only for the domains that \
        require it.",
    references: References {
        masvs: &["MASVS-NETWORK-1"],
        mastg: &["MASTG-TEST-0235"],
        maswe: &["MASWE-0026"],
        cve: &[],
    },
};

/// An application that declares a network security configuration.
pub const NETWORK_SECURITY_CONFIG: Rule = Rule {
    id: "manifest.network.security_config",
    title: "Network security configuration declared",
    severity: Severity::Info,
    description: "android:networkSecurityConfig names a resource that defines the network \
        security configuration of the application: whether cleartext traffic is permitted, \
        which certificate authorities are trusted (including those the user adds), and which \
        certificates are pinned. When it is declared, it alone decides, and \
        android:usesCleartextTraffic is ignored. DROID resolves the resource through the \
        resource table to the path of its XML file, in every configuration of the table, since \
        the application reads it with the configuration of the device; the content of the file \
        is not read yet.",
    recommendation: "Review the configuration: cleartext traffic, trust in user certificate \
        authorities, debug overrides and pins.",
    references: References {
        masvs: &["MASVS-NETWORK-1"],
        mastg: &["MASTG-TEST-0235", "MASTG-TEST-0242", "MASTG-TEST-0286"],
        maswe: &["MASWE-0026", "MASWE-0027"],
        cve: &[],
    },
};

/// A deep link with a custom scheme.
pub const DEEP_LINK: Rule = Rule {
    id: "manifest.intent.deep_link",
    title: "Deep link with a custom scheme",
    severity: Severity::Low,
    description: "An exported activity has an intent filter with the VIEW action, the BROWSABLE \
        category and a custom URI scheme: any web page or application can start it with a URI \
        of its choice, and any other application can declare the same scheme, so that the \
        system may let it receive the links instead.",
    recommendation: "Validate every part of the URI the activity receives before acting on it, \
        and prefer verified Android App Links (http or https with android:autoVerify) for links \
        that carry sensitive data.",
    references: References {
        masvs: &["MASVS-PLATFORM-1"],
        mastg: &["MASTG-TEST-0394"],
        maswe: &["MASWE-0029"],
        cve: &[],
    },
};

/// An http or https link that Android does not verify.
pub const UNVERIFIED_APP_LINK: Rule = Rule {
    id: "manifest.intent.unverified_app_link",
    title: "Web link without verification",
    severity: Severity::Medium,
    description: "An exported activity handles http or https links (VIEW action, BROWSABLE \
        category) in an intent filter that Android does not verify: android:autoVerify is not \
        true, or the filter also declares a scheme that is not http or https, in which case \
        Android does not verify it either. Without verification, the application does not prove \
        that it owns the domain, and another application can declare the same links.",
    recommendation: "Set android:autoVerify=\"true\" on intent filters that handle web links, \
        keep their schemes to http and https, and publish the Digital Asset Links file of each \
        domain.",
    references: References {
        masvs: &["MASVS-PLATFORM-1"],
        mastg: &["MASTG-TEST-0393"],
        maswe: &["MASWE-0029"],
        cve: &[],
    },
};

/// An http or https link that Android verifies.
pub const VERIFIED_APP_LINK: Rule = Rule {
    id: "manifest.intent.verified_app_link",
    title: "Verified web link",
    severity: Severity::Info,
    description: "An exported activity handles http or https links in an intent filter that \
        Android verifies (android:autoVerify with only web schemes). Verification succeeds only \
        if the Digital Asset Links file of each domain names the application, which a static \
        analysis cannot check.",
    recommendation: "Check that each domain publishes a Digital Asset Links file for the \
        application, and validate the URIs the activity receives.",
    references: References {
        masvs: &["MASVS-PLATFORM-1"],
        mastg: &["MASTG-TEST-0393"],
        maswe: &["MASWE-0029"],
        cve: &[],
    },
};

const PERMISSION_REFERENCES: References = References {
    masvs: &["MASVS-PRIVACY-1"],
    mastg: &["MASTG-TEST-0254"],
    maswe: &["MASWE-0066"],
    cve: &[],
};

const PERMISSION_RECOMMENDATION: &str = "Request only the permissions the application needs, and \
    check that each one matches a documented feature.";

/// Requested permissions of the dangerous protection level.
pub const REQUESTED_DANGEROUS: Rule = Rule {
    id: "manifest.permission.requested_dangerous",
    title: "Dangerous permissions requested",
    severity: Severity::Low,
    description: "The application requests permissions that the framework declares with the \
        dangerous protection level: the user grants them at runtime, and they give access to \
        private data or sensitive device features.",
    recommendation: PERMISSION_RECOMMENDATION,
    references: PERMISSION_REFERENCES,
};

/// Requested special access permissions.
pub const REQUESTED_SPECIAL_ACCESS: Rule = Rule {
    id: "manifest.permission.requested_special_access",
    title: "Special access permissions requested",
    severity: Severity::Medium,
    description: "The application requests permissions that the framework declares as special \
        accesses (appop): the user grants them in the system settings, and they give powerful \
        capabilities, such as drawing over other applications, installing packages or managing \
        all files, often abused by malicious applications.",
    recommendation: PERMISSION_RECOMMENDATION,
    references: PERMISSION_REFERENCES,
};

/// Requested permissions of the signature protection level.
pub const REQUESTED_SIGNATURE: Rule = Rule {
    id: "manifest.permission.requested_signature",
    title: "Signature permissions requested",
    severity: Severity::Info,
    description: "The application requests permissions that the framework declares with a \
        signature or internal protection level: Android grants them only to applications signed \
        with the platform key or holding a privileged status or a role, never to an ordinary \
        application. Requesting them suggests a system application, or an application that \
        expects to be installed with privileges.",
    recommendation: PERMISSION_RECOMMENDATION,
    references: PERMISSION_REFERENCES,
};

/// Requested permissions of the normal protection level.
pub const REQUESTED_NORMAL: Rule = Rule {
    id: "manifest.permission.requested_normal",
    title: "Normal permissions requested",
    severity: Severity::Info,
    description: "The application requests permissions that the framework declares with the \
        normal protection level, granted at install time without asking the user.",
    recommendation: PERMISSION_RECOMMENDATION,
    references: PERMISSION_REFERENCES,
};

/// Requested permissions that the framework does not declare.
pub const REQUESTED_UNDECLARED: Rule = Rule {
    id: "manifest.permission.requested_undeclared",
    title: "Permissions requested from other packages",
    severity: Severity::Info,
    description: "The application requests permissions that neither the framework nor the \
        application declares: other applications declare them, such as the services of a \
        vendor or of an application suite, and their protection level depends on which package \
        declares them on the device.",
    recommendation: PERMISSION_RECOMMENDATION,
    references: PERMISSION_REFERENCES,
};

/// A permission that the application declares with a weak protection level.
pub const WEAK_PROTECTION_LEVEL: Rule = Rule {
    id: "manifest.permission.weak_protection_level",
    title: "Custom permission with a weak protection level",
    severity: Severity::Medium,
    description: "The application declares a permission whose protection level lets any \
        application obtain it: normal, the default when android:protectionLevel is absent, \
        grants it to any application that requests it, and dangerous lets the user grant it to \
        any application. A component protected by such a permission is reachable by any \
        application. The severity is low when no component of the application uses it.",
    recommendation: "Declare permissions that protect components with the signature protection \
        level, so that only applications signed with the same key obtain them.",
    references: References {
        masvs: IPC_MASVS,
        mastg: &[],
        maswe: IPC_MASWE,
        cve: &[],
    },
};

/// A task affinity that names another package.
pub const FOREIGN_TASK_AFFINITY: Rule = Rule {
    id: "manifest.task.foreign_affinity",
    title: "Task affinity of another package",
    severity: Severity::Low,
    description: "The task affinity of the application or of an activity is a name outside the \
        package of the application. Android places activities in the task of their affinity: an \
        affinity equal to another package name lets the activity join, or with \
        android:allowTaskReparenting move into, the tasks of that application, which is how \
        task hijacking attacks (such as StrandHogg) display a fake screen in place of a \
        legitimate application. Libraries also use affinities of their own to isolate an \
        activity, so the severity is low, and high with android:allowTaskReparenting, the \
        combination that moves the activity into the other task. An affinity that starts with a \
        dot, which Android keeps as written, cannot name a package and is not reported. No \
        OWASP test covers task hijacking.",
    recommendation: "Leave the task affinity to its default, the package name, or set it to an \
        empty string; an affinity outside the package is rarely legitimate and deserves a \
        review of what the activity displays.",
    references: References::NONE,
};

/// A singleTask activity that keeps an affinity.
pub const HIJACKABLE_TASK: Rule = Rule {
    id: "manifest.task.hijackable_launch_mode",
    title: "singleTask activity with a task affinity",
    severity: Severity::Info,
    description: "The activity is launched in singleTask mode and keeps a task affinity: Android \
        starts it in an existing task with the same affinity when there is one. A malicious \
        application that declares the same affinity can prepare such a task, so that the \
        activity opens on top of the attacker's screens, which then appear to belong to the \
        application (task hijacking, documented in public research since 2015). Most \
        applications launch their main activity this way with the default affinity, so the \
        finding is info; when the affinity of the activity is itself one that another package \
        could own, it takes the severity of the task affinity rule (low, or high with \
        android:allowTaskReparenting). No OWASP test covers task hijacking.",
    recommendation: "Set android:taskAffinity=\"\" on activities that do not need to share a \
        task, or use a launch mode that does not look tasks up by affinity.",
    references: References::NONE,
};

/// A `uses-sdk` read after the `application` element.
pub const USES_SDK_AFTER_APPLICATION: Rule = Rule {
    id: "manifest.sdk.uses_sdk_after_application",
    title: "Target SDK version set after the application element",
    severity: Severity::High,
    description: "The package parser reads the children of the manifest in document order, and \
        the target SDK version is 0 until it reads uses-sdk. The application element and its \
        components are read with the version known at that point, so that a uses-sdk placed \
        after them leaves every default that depends on the target SDK version computed for \
        another version than the one the package declares: content providers without \
        android:exported are exported below 17, cleartext traffic is permitted below 28, \
        hardware acceleration starts at 14, resizeable activities at 24, audio playback capture \
        at 29 and the predictive back callback above 35, legacy external storage is requested \
        below 29, activities are limited to an aspect ratio of 1.86 below 26, and references \
        given as task affinity or process name are ignored below 8. When at least one of these \
        defaults applies and differs between the two versions, tools that take the target SDK \
        version from uses-sdk wherever it stands compute other defaults than Android: this is a \
        divergence, and the severity is high, as for the anomalies of that impact; the evidence \
        lists the defaults that change. When none of them changes, as for old applications \
        whose declared version is below every threshold that applies, Android reads the \
        application as the package declares it, and the finding is info. The build tools place \
        uses-sdk first, so this order is the mark of a manifest written or modified by hand.",
    recommendation: "Analyze the components and the application with the target SDK version \
        the parser knows when it reads them, which the other findings of this report do, and \
        examine why the manifest was reordered.",
    references: References::NONE,
};

/// A boolean attribute written as a string.
pub const NON_CANONICAL_BOOLEAN: Rule = Rule {
    id: "manifest.value.non_canonical_boolean",
    title: "Boolean attribute written as a string",
    severity: Severity::High,
    description: "A boolean attribute that the package parser reads, such as android:exported or \
        android:debuggable, is written as a string instead of a typed boolean, which no build \
        tool writes. Android reads it with TypedArray.getBoolean, which returns true only for \
        the strings \"1\", \"true\" and \"TRUE\", false for any other non-empty string, \
        including \"True\" or \"yes\", and the default of the attribute for an empty string; \
        a string value also counts as a value, so that a component with android:exported=\"yes\" \
        is not exported implicitly by its intent filters. When a reader that ignores case or \
        accepts the usual spellings reads another value than Android, the finding is a \
        divergence, of high severity like the anomalies of that impact; otherwise it is a \
        suspicious construction, of medium severity.",
    recommendation: "Read the attribute as Android does, as the other findings of this report \
        do, and do not trust tools that interpret the string differently.",
    references: References::NONE,
};

/// Every rule, in the order of the catalog.
pub const RULES: &[Rule] = &[
    EXPORTED_UNPROTECTED,
    EXPORTED_WEAK_PERMISSION,
    GRANT_URI_PERMISSIONS,
    DEBUGGABLE,
    TEST_ONLY,
    BACKUP_ALLOWED,
    CLEARTEXT_PERMITTED,
    NETWORK_SECURITY_CONFIG,
    DEEP_LINK,
    UNVERIFIED_APP_LINK,
    VERIFIED_APP_LINK,
    REQUESTED_DANGEROUS,
    REQUESTED_SPECIAL_ACCESS,
    REQUESTED_SIGNATURE,
    REQUESTED_NORMAL,
    REQUESTED_UNDECLARED,
    WEAK_PROTECTION_LEVEL,
    FOREIGN_TASK_AFFINITY,
    HIJACKABLE_TASK,
    USES_SDK_AFTER_APPLICATION,
    NON_CANONICAL_BOOLEAN,
];

/// Where the manifest comes from, for the evidence of the findings.
pub struct Context<'a> {
    /// Name of the manifest entry.
    pub file: &'a str,
    /// Index of the manifest entry in the archive.
    pub entry: usize,
    /// Paths of the elements of the document.
    pub paths: &'a ElementPaths<'a>,
}

impl Context<'_> {
    fn evidence(&self, location: &Location, attribute: Option<&crate::value::Source>) -> Evidence {
        Evidence {
            file: Some(self.file.to_string()),
            entry: Some(self.entry),
            element: Some(self.paths.path(location.element)),
            element_index: Some(location.element),
            offset: Some(location.offset),
            line: Some(location.line),
            attribute: attribute.map(|source| source.name.clone()),
            attribute_index: attribute.map(|source| source.index),
            component: None,
            details: Vec::new(),
        }
    }
}

/// Whether a value may be true: `None` when it cannot, otherwise the
/// references it depends on (none when it is true).
fn may_be_true(read: &Read<bool>, attribute: &str) -> Option<Vec<Unresolved>> {
    match &read.value {
        Val::Known(true) => Some(Vec::new()),
        Val::Known(false) | Val::Invalid(_) => None,
        Val::Unresolved(pending) => Some(vec![unresolved(
            &read
                .source
                .as_ref()
                .map_or_else(|| attribute.to_string(), |source| source.name.clone()),
            *pending,
        )]),
    }
}

/// The value a finding depends on and DROID does not know: a reference that
/// is not resolved, or a string left undecoded, with its reason.
fn unresolved(attribute: &str, pending: Pending) -> Unresolved {
    match pending {
        Pending::Reference(reference) => Unresolved::new(attribute, reference),
        Pending::Undecoded(index) => Unresolved::undecoded(attribute, index),
    }
}

fn describe<T: std::fmt::Display>(value: &Val<T>) -> String {
    match value {
        Val::Known(value) => value.to_string(),
        Val::Unresolved(pending) => pending.to_string(),
        Val::Invalid(reason) => format!("invalid ({reason})"),
    }
}

fn describe_opt(value: &Val<Option<String>>) -> String {
    match value {
        Val::Known(Some(value)) => value.clone(),
        Val::Known(None) => "none".to_string(),
        Val::Unresolved(pending) => pending.to_string(),
        Val::Invalid(reason) => format!("invalid ({reason})"),
    }
}

fn push_list(
    details: &mut Vec<(String, String)>,
    name: &str,
    items: impl IntoIterator<Item = String>,
) {
    let mut items = items.into_iter();
    for item in items.by_ref().take(MAX_DETAILS) {
        details.push((name.to_string(), item));
    }
    let rest = items.count();
    if rest > 0 {
        details.push((name.to_string(), format!("and {rest} more")));
    }
}

fn conditions(details: &mut Vec<(String, String)>, conditions: &[String]) {
    if !conditions.is_empty() {
        push_list(
            details,
            "feature flag",
            conditions
                .iter()
                .map(|flag| format!("{flag} (read only when enabled on the device)")),
        );
    }
}

/// Evaluates every rule on `model`, and hands each finding to `emit`.
pub fn evaluate(model: &ManifestModel, context: &Context<'_>, emit: &mut dyn FnMut(Finding)) {
    let declared = Declared::new(&model.permissions);
    permissions_requested(model, &declared, context, emit);
    declared_permissions(model, context, emit);
    let Some(application) = &model.application else {
        return;
    };
    let package = Package {
        name: model.package.as_deref().unwrap_or(""),
        pending: model.package_pending,
    };
    uses_sdk_order(model, application, context, emit);
    for string in &model.string_booleans {
        non_canonical_boolean(string, context, emit);
    }
    application_rules(model, context, emit);
    application_affinity(&package, application, context, emit);
    for component in &application.components {
        if matches!(component.name.value, Val::Invalid(_)) {
            continue;
        }
        exported(&declared, component, context, emit);
        if component.kind == ComponentKind::Provider {
            grant_uri(component, context, emit);
        }
        if matches!(
            component.kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias
        ) {
            links(component, context, emit);
        }
        if component.kind == ComponentKind::Activity {
            tasks(&package, component, context, emit);
        }
    }
}

fn component_name(component: &Component) -> String {
    describe_opt(&component.name.value)
}

fn component_details(component: &Component) -> Vec<(String, String)> {
    let mut details = vec![
        ("component".to_string(), component.kind.tag().to_string()),
        ("name".to_string(), component_name(component)),
    ];
    let reason = match component.export_reason {
        ExportReason::Attribute => format!(
            "android:exported is {}",
            describe(&component.exported.value)
        ),
        ExportReason::IntentFilters => {
            "no android:exported, and the component has intent filters".to_string()
        }
        ExportReason::NoIntentFilters => "no android:exported, and no intent filter".to_string(),
        ExportReason::ProviderDefault => format!(
            "no android:exported: a provider is exported when the target SDK version is below 17 ({})",
            describe(&component.exported.value)
        ),
    };
    details.push(("exported".to_string(), reason));
    if component.enabled.value != Val::Known(true) {
        details.push((
            "enabled".to_string(),
            format!(
                "{} (the application can enable it at runtime)",
                describe(&component.enabled.value)
            ),
        ));
    }
    let actions: Vec<String> = component
        .retained_filters()
        .flat_map(|filter| {
            filter
                .actions
                .iter()
                .cloned()
                .chain(filter.unknown_actions.iter().map(ToString::to_string))
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    push_list(&mut details, "action", actions);
    conditions(&mut details, &component.conditions);
    details
}

/// The severity of an unprotected component of this kind.
fn exposure_severity(component: &Component) -> Severity {
    match component.kind {
        ComponentKind::Provider => Severity::High,
        ComponentKind::Service => Severity::Medium,
        ComponentKind::Receiver => {
            if only_protected_broadcasts(component) {
                Severity::Low
            } else {
                Severity::Medium
            }
        }
        ComponentKind::Activity | ComponentKind::ActivityAlias => {
            if component.is_launcher() {
                Severity::Info
            } else {
                Severity::Low
            }
        }
    }
}

/// Whether every action that the retained filters of the receiver declare
/// is a protected broadcast, which only the system can send. Another
/// application can still send it an explicit broadcast with another action.
/// An action left undecoded may be any: it is not known to be protected.
fn only_protected_broadcasts(component: &Component) -> bool {
    if component
        .retained_filters()
        .any(|filter| !filter.unknown_actions.is_empty())
    {
        return false;
    }
    let mut actions = component
        .retained_filters()
        .flat_map(|filter| filter.actions.iter())
        .peekable();
    actions.peek().is_some() && actions.all(|action| is_protected_broadcast(action))
}

/// The actions and categories left undecoded that could lower the severity
/// of an exposed component: those that could make an activity an entry
/// point of the launcher, or the receiver of protected broadcasts only.
fn severity_unknowns(component: &Component) -> Vec<Unresolved> {
    let pending: Vec<Pending> = match component.kind {
        ComponentKind::Activity | ComponentKind::ActivityAlias => component.launcher_unknowns(),
        ComponentKind::Receiver => {
            let known_protected = component
                .retained_filters()
                .flat_map(|filter| filter.actions.iter())
                .all(|action| is_protected_broadcast(action));
            if known_protected {
                component
                    .retained_filters()
                    .flat_map(|filter| filter.unknown_actions.iter().copied())
                    .collect()
            } else {
                Vec::new()
            }
        }
        ComponentKind::Service | ComponentKind::Provider => Vec::new(),
    };
    pending
        .into_iter()
        .map(|pending| unresolved("android:name", pending))
        .collect()
}

fn component_mastg(kind: ComponentKind) -> &'static [&'static str] {
    match kind {
        ComponentKind::Activity | ComponentKind::ActivityAlias => ACTIVITY_MASTG,
        ComponentKind::Service => SERVICE_MASTG,
        ComponentKind::Receiver => RECEIVER_MASTG,
        ComponentKind::Provider => PROVIDER_MASTG,
    }
}

fn exported_unresolved(component: &Component) -> Option<Vec<Unresolved>> {
    let mut refs = may_be_true(&component.exported, "android:exported")?;
    if component.export_reason == ExportReason::ProviderDefault {
        refs = refs
            .into_iter()
            .map(|mut entry| {
                if entry.attribute == "android:exported" {
                    entry.attribute = "android:targetSdkVersion".to_string();
                }
                entry
            })
            .collect();
    }
    Some(refs)
}

/// How a permission protects a component, for one access.
enum Protection {
    None,
    Strong,
    Weak(String, bool),
    Unresolved(Pending),
}

fn protection(declared: &Declared<'_>, permission: &Read<Option<String>>) -> Protection {
    match &permission.value {
        Val::Known(None) => Protection::None,
        Val::Unresolved(reference) => Protection::Unresolved(*reference),
        Val::Invalid(_) => Protection::Strong,
        Val::Known(Some(name)) => {
            let declaration = Declaration::of(name, declared);
            let describe = format!("{name} ({})", declaration.describe());
            match (&declaration, declaration.weakest()) {
                (Declaration::Undeclared, _) => Protection::Weak(
                    format!(
                        "{name} (declared by no package: another application can declare it first)"
                    ),
                    true,
                ),
                (Declaration::Application(Val::Unresolved(reference)), _) => {
                    Protection::Unresolved(*reference)
                }
                (_, Some(category)) if category.obtainable() => Protection::Weak(
                    describe,
                    matches!(category, Category::Normal | Category::Undefined),
                ),
                _ => Protection::Strong,
            }
        }
    }
}

fn exported(
    declared: &Declared<'_>,
    component: &Component,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let Some(export_refs) = exported_unresolved(component) else {
        return;
    };
    let accesses: Vec<(&str, &Read<Option<String>>, bool)> =
        if component.kind == ComponentKind::Provider {
            vec![
                (
                    "read",
                    &component.permission,
                    component.permission_inherited,
                ),
                (
                    "write",
                    &component.write_permission,
                    component.write_permission_inherited,
                ),
            ]
        } else {
            vec![(
                "access",
                &component.permission,
                component.permission_inherited,
            )]
        };
    let mut unprotected = Vec::new();
    let mut weak = Vec::new();
    let mut weak_open = false;
    let mut weak_refs: Vec<Unresolved> = Vec::new();
    let mut refs_unprotected = export_refs.clone();
    for (access, permission, inherited) in &accesses {
        let origin = if *inherited {
            " (from the application element)"
        } else {
            ""
        };
        match protection(declared, permission) {
            Protection::None => unprotected.push(access.to_string()),
            Protection::Unresolved(pending) => {
                unprotected.push(match pending {
                    Pending::Reference(_) => {
                        format!("{access} (permission given as an unresolved reference)")
                    }
                    Pending::Undecoded(_) => format!(
                        "{access} (permission given as a string that the reader left undecoded)"
                    ),
                });
                refs_unprotected.push(unresolved(
                    permission
                        .source
                        .as_ref()
                        .map_or("android:permission", |source| source.name.as_str()),
                    pending,
                ));
            }
            Protection::Weak(text, open) => {
                weak.push(format!("{access}: {text}{origin}"));
                weak_open |= open;
                // A permission declared under a name left undecoded may be
                // this one, with a level DROID does not know.
                if let Val::Known(Some(name)) = &permission.value
                    && matches!(Declaration::of(name, declared), Declaration::Undeclared)
                {
                    weak_refs.extend(
                        declared
                            .unknown
                            .iter()
                            .map(|pending| unresolved("android:name", *pending)),
                    );
                }
            }
            Protection::Strong => {}
        }
    }
    let severity = exposure_severity(component);
    // The severity is that of the worst case: the actions and categories left
    // undecoded that could lower it are unresolved values of the findings.
    let severity_refs = severity_unknowns(component);
    refs_unprotected.extend(severity_refs.iter().cloned());
    let name = component_name(component);
    let kind = component.kind.tag();
    let references = |rule: &Rule| References {
        mastg: component_mastg(component.kind),
        ..rule.references
    };
    if !unprotected.is_empty() {
        let mut evidence =
            context.evidence(&component.location, component.exported.source.as_ref());
        evidence.details = component_details(component);
        push_list(
            &mut evidence.details,
            "unprotected",
            unprotected.iter().cloned(),
        );
        let launcher = if component.is_launcher() {
            " It is an entry point of the launcher, exported by design."
        } else if component.kind == ComponentKind::Receiver && only_protected_broadcasts(component)
        {
            " Its intent filters only declare protected broadcasts, which only the system can send, but another application can still send it an explicit broadcast."
        } else {
            ""
        };
        let message = if component.kind == ComponentKind::Provider {
            format!(
                "Provider {name} is exported without a permission for {}.{launcher}",
                unprotected.join(" and ")
            )
        } else {
            format!("The {kind} {name} is exported and no permission protects it.{launcher}")
        };
        emit(
            Finding::of(&EXPORTED_UNPROTECTED, message, evidence)
                .with_severity(severity)
                .with_references(references(&EXPORTED_UNPROTECTED))
                .with_unresolved(refs_unprotected),
        );
    }
    if !weak.is_empty() {
        let mut evidence =
            context.evidence(&component.location, component.permission.source.as_ref());
        evidence.details = component_details(component);
        push_list(&mut evidence.details, "permission", weak.iter().cloned());
        let severity = if weak_open {
            severity
        } else {
            severity.lower()
        };
        emit(
            Finding::of(
                &EXPORTED_WEAK_PERMISSION,
                format!("The {kind} {name} is exported and protected by a permission that other applications can obtain."),
                evidence,
            )
            .with_severity(severity)
            .with_references(references(&EXPORTED_WEAK_PERMISSION))
            .with_unresolved(
                export_refs
                    .into_iter()
                    .chain(severity_refs)
                    .chain(weak_refs)
                    .collect(),
            ),
        );
    }
}

fn grant_uri(component: &Component, context: &Context<'_>, emit: &mut dyn FnMut(Finding)) {
    let Some(mut refs) = may_be_true(
        &component.grant_uri_permissions,
        "android:grantUriPermissions",
    ) else {
        return;
    };
    let exported = may_be_true(&component.exported, "android:exported");
    let severity = match &exported {
        Some(export_refs) => {
            refs.extend(export_refs.iter().cloned());
            Severity::Medium
        }
        None => GRANT_URI_PERMISSIONS.severity,
    };
    let mut evidence = context.evidence(
        &component.location,
        component.grant_uri_permissions.source.as_ref(),
    );
    evidence.details = component_details(component);
    evidence.details.push((
        "authorities".to_string(),
        describe_opt(&component.authorities.value),
    ));
    evidence.details.push((
        "grant-uri-permission".to_string(),
        format!("{} element(s) with a path", component.grant_uri_paths),
    ));
    let exported_text = if exported.is_some() {
        " and is exported"
    } else {
        ""
    };
    emit(
        Finding::of(
            &GRANT_URI_PERMISSIONS,
            format!(
                "Provider {} grants URI permissions{exported_text}.",
                component_name(component)
            ),
            evidence,
        )
        .with_severity(severity)
        .with_unresolved(refs),
    );
}

fn application_rules(model: &ManifestModel, context: &Context<'_>, emit: &mut dyn FnMut(Finding)) {
    let Some(application) = &model.application else {
        return;
    };
    let base = |read: &Read<bool>| context.evidence(&application.location, read.source.as_ref());
    let mut application_details = Vec::new();
    conditions(&mut application_details, &application.conditions);

    if let Some(refs) = may_be_true(&application.debuggable, "android:debuggable") {
        let mut evidence = base(&application.debuggable);
        evidence.details = application_details.clone();
        emit(
            Finding::of(
                &DEBUGGABLE,
                "The application is debuggable.".to_string(),
                evidence,
            )
            .with_unresolved(refs),
        );
    }
    if let Some(refs) = may_be_true(&application.test_only, "android:testOnly") {
        let mut evidence = base(&application.test_only);
        evidence.details = application_details.clone();
        emit(
            Finding::of(
                &TEST_ONLY,
                "The application is marked as a test package.".to_string(),
                evidence,
            )
            .with_unresolved(refs),
        );
    }
    if let Some(refs) = may_be_true(&application.allow_backup, "android:allowBackup") {
        let mut evidence = base(&application.allow_backup);
        evidence.details = application_details.clone();
        let origin = if application.allow_backup.explicit() {
            "android:allowBackup is true"
        } else {
            "android:allowBackup is absent, and defaults to true"
        };
        evidence
            .details
            .push(("allowBackup".to_string(), origin.to_string()));
        let mut rules = false;
        if let Val::Known(Some(resource)) = application.full_backup_content.value {
            evidence.details.push((
                "fullBackupContent".to_string(),
                format!("@0x{resource:08x}"),
            ));
            rules = true;
        }
        if application.full_backup_disabled {
            evidence.details.push((
                "fullBackupContent".to_string(),
                "false (full backup disabled; key-value backup through a backup agent remains)"
                    .to_string(),
            ));
            rules = true;
        }
        if let Val::Known(Some(resource)) = application.data_extraction_rules.value {
            evidence.details.push((
                "dataExtractionRules".to_string(),
                format!("@0x{resource:08x}"),
            ));
            rules = true;
        }
        if application.backup_agent.value != Val::Known(None) {
            evidence.details.push((
                "backupAgent".to_string(),
                describe_opt(&application.backup_agent.value),
            ));
        }
        let severity = if rules {
            Severity::Info
        } else {
            BACKUP_ALLOWED.severity
        };
        let message = if rules {
            "Backup is allowed, with backup rules that DROID does not read yet."
        } else {
            "Backup is allowed, without backup rules: all the data of the application can be backed up."
        };
        emit(
            Finding::of(&BACKUP_ALLOWED, message.to_string(), evidence)
                .with_severity(severity)
                .with_unresolved(refs),
        );
    }

    let config = &application.network_security_config;
    if let Val::Known(Some(resource)) = config.value {
        let mut evidence = context.evidence(&application.location, config.source.as_ref());
        evidence.details = application_details.clone();
        evidence.details.push((
            "networkSecurityConfig".to_string(),
            format!("@0x{resource:08x}"),
        ));
        let attribute = config
            .source
            .as_ref()
            .map_or("android:networkSecurityConfig", |source| {
                source.name.as_str()
            });
        let mut resolved = Vec::new();
        match &application.network_security_files {
            Some(ConfigFiles::Values(values)) => {
                for (configuration, value) in values {
                    evidence
                        .details
                        .push((format!("file ({configuration})"), value.clone()));
                }
                let value = match values.as_slice() {
                    [] => "no value in any configuration".to_string(),
                    [(_, value)] => value.clone(),
                    _ => values
                        .iter()
                        .map(|(configuration, value)| format!("{value} ({configuration})"))
                        .collect::<Vec<_>>()
                        .join(", "),
                };
                resolved.push(Resolved {
                    attribute: attribute.to_string(),
                    reference: resource,
                    value,
                });
            }
            Some(ConfigFiles::TooMany) => evidence.details.push((
                "file".to_string(),
                "more values than DROID reports".to_string(),
            )),
            None => {}
        }
        if application.uses_cleartext_traffic.explicit() {
            evidence.details.push((
                "usesCleartextTraffic".to_string(),
                format!(
                    "{} (ignored: the configuration decides)",
                    describe(&application.uses_cleartext_traffic.value)
                ),
            ));
        }
        let mut finding = Finding::of(
            &NETWORK_SECURITY_CONFIG,
            format!(
                "The application declares a network security configuration, resource 0x{resource:08x}."
            ),
            evidence,
        );
        finding.resolved = resolved;
        emit(finding);
    } else if let Some(refs) = may_be_true(
        &application.uses_cleartext_traffic,
        "android:usesCleartextTraffic",
    ) {
        let mut evidence = base(&application.uses_cleartext_traffic);
        evidence.details = application_details;
        let refs = refs
            .into_iter()
            .map(|mut entry| {
                if !application.uses_cleartext_traffic.explicit() {
                    entry.attribute = "android:targetSdkVersion".to_string();
                }
                entry
            })
            .collect();
        let message = if application.uses_cleartext_traffic.explicit() {
            "android:usesCleartextTraffic is true, and no network security configuration overrides it.".to_string()
        } else {
            format!(
                "Cleartext traffic is permitted by default: no android:usesCleartextTraffic, no network security configuration, and a target SDK version of {} when the package parser reaches the application element.",
                application.target_sdk.describe()
            )
        };
        if !application.uses_cleartext_traffic.explicit() {
            evidence.details.push((
                "target SDK at the application element".to_string(),
                application.target_sdk.describe(),
            ));
            if application.target_sdk != model.target_sdk {
                evidence.details.push((
                    "target SDK of the package".to_string(),
                    format!(
                        "{} (uses-sdk comes after the application element)",
                        model.target_sdk.describe()
                    ),
                ));
            }
        }
        emit(Finding::of(&CLEARTEXT_PERMITTED, message, evidence).with_unresolved(refs));
    }
}

/// What a scheme of a filter may be.
fn web_schemes(filter: &IntentFilter) -> (bool, bool, Vec<Unresolved>) {
    let mut web = false;
    let mut other = false;
    let mut refs = Vec::new();
    for scheme in &filter.schemes {
        match scheme {
            Val::Known(scheme) if scheme == "http" || scheme == "https" => web = true,
            Val::Known(_) => other = true,
            Val::Unresolved(reference) => refs.push(unresolved("android:scheme", *reference)),
            Val::Invalid(_) => {}
        }
    }
    (web, other, refs)
}

fn links(component: &Component, context: &Context<'_>, emit: &mut dyn FnMut(Finding)) {
    let Some(export_refs) = may_be_true(&component.exported, "android:exported") else {
        return;
    };
    for filter in component.retained_filters() {
        // An action or a category left undecoded may be VIEW or BROWSABLE:
        // the filter is evaluated as a link, the worst case.
        let (Some(view), Some(browsable)) = (
            filter.may_have_action("android.intent.action.VIEW"),
            filter.may_have_category("android.intent.category.BROWSABLE"),
        ) else {
            continue;
        };
        if filter.schemes.is_empty() {
            continue;
        }
        let (web, other, scheme_refs) = web_schemes(filter);
        let filter_refs: Vec<Unresolved> = view
            .into_iter()
            .chain(browsable)
            .map(|pending| unresolved("android:name", pending))
            .collect();
        // What every finding of the filter depends on: the export and the
        // actions and categories left undecoded.
        let export_refs: Vec<Unresolved> = export_refs
            .iter()
            .cloned()
            .chain(filter_refs.iter().cloned())
            .collect();
        let mut evidence = context.evidence(&filter.location, filter.auto_verify.source.as_ref());
        evidence.details = vec![
            ("component".to_string(), component.kind.tag().to_string()),
            ("name".to_string(), component_name(component)),
        ];
        push_list(
            &mut evidence.details,
            "scheme",
            filter.schemes.iter().map(describe),
        );
        push_list(
            &mut evidence.details,
            "host",
            filter.hosts.iter().map(describe),
        );
        push_list(
            &mut evidence.details,
            "path",
            filter.paths.iter().map(describe),
        );
        conditions(&mut evidence.details, &filter.conditions);
        let name = component_name(component);
        let mut refs = export_refs.clone();
        refs.extend(scheme_refs.iter().cloned());
        if other || !scheme_refs.is_empty() {
            let custom: Vec<String> = filter
                .schemes
                .iter()
                .filter_map(|scheme| match scheme {
                    Val::Known(s) if s != "http" && s != "https" => Some(s.clone()),
                    Val::Unresolved(pending) => Some(pending.to_string()),
                    _ => None,
                })
                .collect();
            emit(
                Finding::of(
                    &DEEP_LINK,
                    format!(
                        "The {} {name} opens links with the scheme {}.",
                        component.kind.tag(),
                        custom.join(", ")
                    ),
                    evidence.clone(),
                )
                .with_unresolved(if other {
                    export_refs.clone()
                } else {
                    refs.clone()
                }),
            );
        }
        if web || !scheme_refs.is_empty() {
            // Verified only with autoVerify and nothing but web schemes.
            let verify = may_be_true(&filter.auto_verify, "android:autoVerify");
            let verified_possible = verify.is_some() && !other;
            let unverified_possible = verify.as_ref().is_none_or(|refs| !refs.is_empty()) || other;
            if unverified_possible {
                let mut refs = refs.clone();
                if let Some(verify_refs) = &verify {
                    refs.extend(verify_refs.iter().cloned());
                }
                let reason = if other && verify.is_some() {
                    "android:autoVerify is set, but the filter also declares a scheme that is not http or https, so Android does not verify it"
                } else {
                    "android:autoVerify is not true"
                };
                emit(
                    Finding::of(
                        &UNVERIFIED_APP_LINK,
                        format!(
                            "The {} {name} opens web links that Android does not verify: {reason}.",
                            component.kind.tag()
                        ),
                        evidence.clone(),
                    )
                    .with_unresolved(refs),
                );
            }
            if verified_possible {
                let mut refs = refs;
                if let Some(verify_refs) = verify {
                    refs.extend(verify_refs);
                }
                emit(
                    Finding::of(
                        &VERIFIED_APP_LINK,
                        format!(
                            "The {} {name} opens web links that Android verifies.",
                            component.kind.tag()
                        ),
                        evidence,
                    )
                    .with_unresolved(refs),
                );
            }
        }
    }
}

/// Whether an affinity belongs to the package.
/// The package name as a message shows it.
fn package_text(package: &Package<'_>) -> String {
    package.pending.map_or_else(
        || package.name.to_string(),
        |pending| format!("({pending})"),
    )
}

fn own_affinity(package: &str, affinity: &str) -> bool {
    affinity == package
        || affinity
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with(':') || rest.starts_with('.'))
}

/// Whether an affinity can be the name of another package: outside the
/// package, and shaped like a package name (Android keeps an affinity that
/// starts with a dot as written, which no package name can be).
/// The package name, as far as DROID knows it.
struct Package<'a> {
    /// The name, empty when unknown.
    name: &'a str,
    /// Why DROID does not know it, when the attribute is a string left
    /// undecoded.
    pending: Option<Pending>,
}

/// Whether an explicit task affinity may lie outside the package: `None`
/// when it cannot, otherwise the values it depends on that DROID does not
/// know (none when it does), with the affinity as the report shows it. An
/// affinity or a package name that DROID does not know may be any: the
/// worst case is an affinity outside the package.
fn may_be_foreign(
    package: &Package<'_>,
    affinity: &Read<Option<String>>,
) -> Option<(Vec<Unresolved>, String)> {
    if !affinity.explicit() {
        return None;
    }
    let package_refs = || -> Vec<Unresolved> {
        package
            .pending
            .map(|pending| unresolved("package", pending))
            .into_iter()
            .collect()
    };
    match &affinity.value {
        Val::Known(Some(text)) => {
            let foreign = match package.pending {
                // Any package but its own: foreign if it looks like one.
                Some(_) => foreign_affinity("?", text),
                None => foreign_affinity(package.name, text),
            };
            foreign.then(|| (package_refs(), text.clone()))
        }
        Val::Unresolved(pending) => {
            let mut refs = vec![unresolved(
                affinity
                    .source
                    .as_ref()
                    .map_or("android:taskAffinity", |source| source.name.as_str()),
                *pending,
            )];
            refs.extend(package_refs());
            Some((refs, pending.to_string()))
        }
        Val::Known(None) | Val::Invalid(_) => None,
    }
}

fn foreign_affinity(package: &str, affinity: &str) -> bool {
    !package.is_empty()
        && !own_affinity(package, affinity)
        && affinity.contains('.')
        && !affinity.starts_with('.')
        && affinity
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

fn uses_sdk_order(
    model: &ManifestModel,
    application: &crate::model::Application,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    if application.target_sdk == model.target_sdk {
        return;
    }
    let Some(location) = &model.uses_sdk else {
        return;
    };
    let mut evidence = context.evidence(location, None);
    evidence
        .details
        .push(("impact".to_string(), "divergence".to_string()));
    evidence.details.push((
        "target SDK at the application element".to_string(),
        application.target_sdk.describe(),
    ));
    evidence.details.push((
        "target SDK of the package".to_string(),
        model.target_sdk.describe(),
    ));
    let defaults = application
        .components
        .iter()
        .filter(|component| component.export_reason == ExportReason::ProviderDefault)
        .count();
    evidence.details.push((
        "providers without android:exported".to_string(),
        defaults.to_string(),
    ));
    if !application.uses_cleartext_traffic.explicit() {
        evidence.details.push((
            "cleartext traffic by default".to_string(),
            describe(&application.uses_cleartext_traffic.value),
        ));
    }
    let mut refs = match model.target_sdk.value() {
        Val::Unresolved(pending) => vec![unresolved("android:targetSdkVersion", pending)],
        Val::Known(_) | Val::Invalid(_) => Vec::new(),
    };
    // The defaults that apply and differ between the two versions; when one
    // of the versions is not known, every default that applies may differ.
    let versions = (
        application.target_sdk.value().known().copied(),
        model.target_sdk.value().known().copied(),
    );
    let mut changed = 0usize;
    for &(default, count) in &application.sdk_defaults {
        let (at_application, declared) = match versions {
            (Some(at_application), Some(declared)) => {
                let (a, d) = (default.holds(at_application), default.holds(declared));
                if a == d {
                    continue;
                }
                (default.describe(a), default.describe(d))
            }
            _ => ("unknown", "unknown"),
        };
        changed = changed.saturating_add(1);
        if default == SdkDefault::MaxAspectRatio {
            refs.extend(
                application
                    .max_aspect_unknowns
                    .iter()
                    .map(|pending| unresolved("android:name", *pending)),
            );
        }
        evidence.details.push((
            "changed default".to_string(),
            format!(
                "{} ({count} element(s)): {at_application} for {}, {declared} for {}",
                default.attribute(),
                application.target_sdk.describe(),
                model.target_sdk.describe()
            ),
        ));
    }
    let (severity, impact, consequence) = if changed > 0 {
        (
            Severity::High,
            "divergence",
            format!("{changed} default(s) differ from those of the declared version."),
        )
    } else {
        (
            Severity::Info,
            "informational",
            "No default that applies here differs between the two versions.".to_string(),
        )
    };
    if let Some(entry) = evidence
        .details
        .iter_mut()
        .find(|(key, _)| key.as_str() == "impact")
    {
        entry.1 = impact.to_string();
    }
    emit(
        Finding::of(
            &USES_SDK_AFTER_APPLICATION,
            format!(
                "uses-sdk comes after the application element: Android computes the defaults of the application and its components for a target SDK version of {}, while the package declares {}. {consequence}",
                application.target_sdk.describe(),
                model.target_sdk.describe()
            ),
            evidence,
        )
        .with_severity(severity)
        .with_unresolved(refs),
    );
}

fn non_canonical_boolean(
    string: &crate::model::StringBoolean,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let divergent = string.divergent();
    let mut evidence = context.evidence(&string.location, Some(&string.source));
    evidence.details.push((
        "impact".to_string(),
        if divergent {
            "divergence"
        } else {
            "suspicious"
        }
        .to_string(),
    ));
    evidence
        .details
        .push(("element".to_string(), string.tag.to_string()));
    let text = match &string.text {
        Val::Known(text) => format!("\"{text}\""),
        Val::Unresolved(pending) => pending.to_string(),
        Val::Invalid(reason) => format!("invalid ({reason})"),
    };
    evidence.details.push(("value".to_string(), text.clone()));
    let android = match (string.android, &string.text) {
        (Some(value), _) => value.to_string(),
        (None, Val::Known(_)) => "the default of the attribute (empty string)".to_string(),
        (None, _) => "a value DROID does not know".to_string(),
    };
    evidence
        .details
        .push(("Android reads".to_string(), android.clone()));
    if let Some(lenient) = string.lenient() {
        evidence
            .details
            .push(("a lenient reader reads".to_string(), lenient.to_string()));
    }
    // A string left undecoded may be any string: it is evaluated as one that
    // Android and a lenient reader read differently, the worst case.
    let refs: Vec<Unresolved> = string
        .text
        .pending()
        .map(|pending| unresolved(&string.source.name, pending))
        .into_iter()
        .collect();
    let message = if !refs.is_empty() {
        format!(
            "{} is a string that the reader left undecoded: Android reads it as a boolean, which a reader that ignores case or accepts the usual spellings may read differently.",
            string.source.name
        )
    } else if divergent {
        format!(
            "{} is the string {text}: Android reads {android}, while a reader that ignores case or accepts the usual spellings reads {}.",
            string.source.name,
            !string.android.unwrap_or(false)
        )
    } else {
        format!(
            "{} is the string {text}, which Android reads as {android}.",
            string.source.name
        )
    };
    emit(
        Finding::of(&NON_CANONICAL_BOOLEAN, message, evidence)
            .with_severity(if divergent {
                Severity::High
            } else {
                Severity::Medium
            })
            .with_unresolved(refs),
    );
}

fn application_affinity(
    package: &Package<'_>,
    application: &crate::model::Application,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let affinity = &application.task_affinity;
    let Some((affinity_refs, text)) = may_be_foreign(package, affinity) else {
        return;
    };
    let reparent = may_be_true(
        &application.allow_task_reparenting,
        "android:allowTaskReparenting",
    );
    let mut evidence = context.evidence(&application.location, affinity.source.as_ref());
    evidence
        .details
        .push(("taskAffinity".to_string(), text.clone()));
    evidence.details.push((
        "allowTaskReparenting".to_string(),
        describe(&application.allow_task_reparenting.value),
    ));
    let inheriting = application
        .components
        .iter()
        .filter(|component| {
            component.kind == ComponentKind::Activity && !component.task_affinity.explicit()
        })
        .count();
    evidence.details.push((
        "activities that inherit it".to_string(),
        inheriting.to_string(),
    ));
    conditions(&mut evidence.details, &application.conditions);
    let (severity, mut refs) = match reparent {
        Some(refs) => (Severity::High, refs),
        None => (FOREIGN_TASK_AFFINITY.severity, Vec::new()),
    };
    refs.extend(affinity_refs);
    let package_text = package_text(package);
    emit(
        Finding::of(
            &FOREIGN_TASK_AFFINITY,
            format!("The application has the task affinity {text}, outside the package {package_text}, inherited by {inheriting} activity(ies)."),
            evidence,
        )
        .with_severity(severity)
        .with_unresolved(refs),
    );
}

fn tasks(
    package: &Package<'_>,
    component: &Component,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let name = component_name(component);
    let affinity = &component.task_affinity;
    let foreign_refs = may_be_foreign(package, affinity);
    if let Some((affinity_refs, text)) = &foreign_refs {
        let reparent = may_be_true(
            &component.allow_task_reparenting,
            "android:allowTaskReparenting",
        );
        let mut evidence = context.evidence(&component.location, affinity.source.as_ref());
        evidence.details = component_details(component);
        evidence
            .details
            .push(("taskAffinity".to_string(), text.clone()));
        evidence.details.push((
            "allowTaskReparenting".to_string(),
            describe(&component.allow_task_reparenting.value),
        ));
        let (severity, mut refs) = match reparent {
            Some(refs) => (Severity::High, refs),
            None => (FOREIGN_TASK_AFFINITY.severity, Vec::new()),
        };
        refs.extend(affinity_refs.iter().cloned());
        let package_text = package_text(package);
        emit(
            Finding::of(
                &FOREIGN_TASK_AFFINITY,
                format!(
                    "Activity {name} has the task affinity {text}, outside the package {package_text}."
                ),
                evidence,
            )
            .with_severity(severity)
            .with_unresolved(refs),
        );
    }
    let single_task = match &component.launch_mode.value {
        Val::Known(mode) => (*mode == LAUNCH_SINGLE_TASK).then(Vec::new),
        Val::Unresolved(reference) => Some(vec![unresolved("android:launchMode", *reference)]),
        Val::Invalid(_) => None,
    };
    let Some(mut refs) = single_task else {
        return;
    };
    let affinity_text = match &affinity.value {
        Val::Known(Some(text)) => text.clone(),
        Val::Known(None) | Val::Invalid(_) => return,
        Val::Unresolved(pending) => {
            refs.push(unresolved("android:taskAffinity", *pending));
            pending.to_string()
        }
    };
    // The worst case: an affinity that may be foreign is taken as foreign.
    let foreign = foreign_refs.is_some();
    if let Some((affinity_refs, _)) = &foreign_refs {
        for entry in affinity_refs {
            if !refs.contains(entry) {
                refs.push(entry.clone());
            }
        }
    }
    let severity = if !foreign {
        HIJACKABLE_TASK.severity
    } else if let Some(reparent) = may_be_true(
        &component.allow_task_reparenting,
        "android:allowTaskReparenting",
    ) {
        refs.extend(reparent);
        Severity::High
    } else {
        FOREIGN_TASK_AFFINITY.severity
    };
    let mut evidence = context.evidence(&component.location, component.launch_mode.source.as_ref());
    evidence.details = component_details(component);
    if foreign {
        evidence.details.push((
            "affinity".to_string(),
            "outside the package: the severity follows the task affinity rule".to_string(),
        ));
    }
    evidence.details.push((
        "launchMode".to_string(),
        describe(&component.launch_mode.value),
    ));
    evidence.details.push((
        "taskAffinity".to_string(),
        if affinity.explicit() {
            affinity_text.clone()
        } else {
            format!("{affinity_text} (default)")
        },
    ));
    emit(
        Finding::of(
            &HIJACKABLE_TASK,
            format!("Activity {name} is launched in singleTask mode with the task affinity {affinity_text}."),
            evidence,
        )
        .with_severity(severity)
        .with_unresolved(refs),
    );
}

/// The group of a requested permission: the category of its framework
/// declaration (an undefined base level counting as normal), `None` for a
/// permission declared by no package, and no group for the permissions that
/// the application declares itself, whose protection the rule on declared
/// permissions covers.
fn group(declaration: &Declaration) -> Option<Option<Category>> {
    match declaration {
        Declaration::Framework(_) => Some(Some(match declaration.weakest()? {
            Category::Undefined => Category::Normal,
            category => category,
        })),
        Declaration::Application(_) => None,
        Declaration::Undeclared => Some(None),
    }
}

fn permissions_requested(
    model: &ManifestModel,
    declared: &Declared<'_>,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let groups = [
        (Some(Category::Dangerous), &REQUESTED_DANGEROUS),
        (Some(Category::SpecialAccess), &REQUESTED_SPECIAL_ACCESS),
        (Some(Category::Signature), &REQUESTED_SIGNATURE),
        (Some(Category::Normal), &REQUESTED_NORMAL),
        (None, &REQUESTED_UNDECLARED),
    ];
    let Some(root) = &model.root else {
        return;
    };
    for (category, rule) in groups {
        let category: Option<Category> = category;
        let mut names: Vec<String> = Vec::new();
        let mut refs: Vec<Unresolved> = Vec::new();
        for requested in &model.uses_permissions {
            let name = match &requested.name {
                Val::Known(name) => {
                    if group(&Declaration::of(name, declared)) != Some(category) {
                        continue;
                    }
                    name.clone()
                }
                // A name DROID does not know may be any permission: it is
                // counted in every category, the worst case for each.
                Val::Unresolved(pending) => {
                    let attribute = requested
                        .source
                        .as_ref()
                        .map_or("android:name", |source| source.name.as_str());
                    refs.push(unresolved(attribute, *pending));
                    pending.to_string()
                }
                Val::Invalid(_) => continue,
            };
            let mut text = format!("{name} (line {})", requested.location.line);
            if let Some(max) = &requested.max_sdk {
                text.push_str(&format!(", only up to SDK {}", describe(max)));
            }
            if requested.tag != "uses-permission" {
                text.push_str(&format!(", {}", requested.tag));
            }
            if !requested.conditions.is_empty() {
                text.push_str(&format!(
                    ", feature flags {}",
                    requested.conditions.join(" ")
                ));
            }
            names.push(text);
        }
        if names.is_empty() {
            continue;
        }
        let mut evidence = context.evidence(root, None);
        let count = names.len();
        push_list(&mut evidence.details, "permission", names);
        emit(
            Finding::of(
                rule,
                format!("The application requests {count} permission(s) of this category."),
                evidence,
            )
            .with_unresolved(refs),
        );
    }
}

fn declared_permissions(
    model: &ManifestModel,
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    let permissions: Vec<&Read<Option<String>>> = model
        .application
        .iter()
        .flat_map(|application| {
            application
                .components
                .iter()
                .flat_map(|component| [&component.permission, &component.write_permission])
                .chain(std::iter::once(&application.permission))
        })
        .collect();
    let used: HashSet<&str> = permissions
        .iter()
        .filter_map(|read| read.value.known().and_then(Option::as_deref))
        .collect();
    // Permissions that protect a component under a name DROID does not know:
    // each may be any declared permission.
    let used_unknown: Vec<Unresolved> = permissions
        .iter()
        .filter_map(|read| {
            let pending = read.value.pending()?;
            Some(unresolved(
                read.source
                    .as_ref()
                    .map_or("android:permission", |source| source.name.as_str()),
                pending,
            ))
        })
        .collect();
    for permission in &model.permissions {
        weak_permission(permission, &used, &used_unknown, context, emit);
    }
}

fn weak_permission(
    permission: &DeclaredPermission,
    used: &HashSet<&str>,
    used_unknown: &[Unresolved],
    context: &Context<'_>,
    emit: &mut dyn FnMut(Finding),
) {
    // A name DROID does not know is a permission all the same, which may be
    // any: it is reported, as protecting a component, the worst case.
    let (name, name_refs) = match &permission.name.value {
        Val::Known(Some(name)) => (name.clone(), Vec::new()),
        Val::Unresolved(pending) => (
            pending.to_string(),
            vec![unresolved(
                permission
                    .name
                    .source
                    .as_ref()
                    .map_or("android:name", |source| source.name.as_str()),
                *pending,
            )],
        ),
        Val::Known(None) | Val::Invalid(_) => return,
    };
    let (level_text, mut refs) = match &permission.protection_level.value {
        Val::Known(level) => {
            if !Category::of(*level).obtainable() {
                return;
            }
            (crate::permissions::describe_level(*level), Vec::new())
        }
        Val::Unresolved(pending) => (
            pending.to_string(),
            vec![unresolved("android:protectionLevel", *pending)],
        ),
        Val::Invalid(_) => return,
    };
    refs.extend(name_refs.iter().cloned());
    let in_use = if used.contains(name.as_str()) {
        true
    } else if !name_refs.is_empty() {
        !used.is_empty() || !used_unknown.is_empty()
    } else if used_unknown.is_empty() {
        false
    } else {
        refs.extend(used_unknown.iter().cloned());
        true
    };
    let mut evidence = context.evidence(
        &permission.location,
        permission.protection_level.source.as_ref(),
    );
    evidence
        .details
        .push(("permission".to_string(), name.clone()));
    evidence.details.push((
        "protectionLevel".to_string(),
        if permission.protection_level.explicit() {
            level_text.clone()
        } else {
            format!("{level_text} (default)")
        },
    ));
    evidence.details.push((
        "protects a component".to_string(),
        if in_use { "yes" } else { "no" }.to_string(),
    ));
    conditions(&mut evidence.details, &permission.conditions);
    let severity = if in_use {
        WEAK_PROTECTION_LEVEL.severity
    } else {
        Severity::Low
    };
    emit(
        Finding::of(
            &WEAK_PROTECTION_LEVEL,
            format!("The application declares the permission {name} with the protection level {level_text}."),
            evidence,
        )
        .with_severity(severity)
        .with_unresolved(refs),
    );
}
