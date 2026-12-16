// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The semantic model of the manifest, as the package installer builds it.
//!
//! The model follows the grammar that the package parser walks: only the
//! root element, which must be `manifest`, only its first `application`, and
//! components only as direct children of that `application`. Every attribute
//! is read with the lookup the parser uses for it (by resource identifier
//! for almost all of them, by name for `package`, intent actions and
//! categories, and feature flags) and converted like `TypedArray` converts
//! it. Defaults that depend on the target SDK version use the version known
//! when the parser reaches the element, which depends on where `uses-sdk`
//! stands in the document.

use std::collections::{HashMap, HashSet};

use droid_axml::xml::{ANDROID_NAMESPACE, Child, Element, XmlDocument};

use crate::resources::Resolver;
use crate::value::{Attributes, Pending, Read, Val};

/// `Build.VERSION_CODES.FROYO`.
const FROYO: i32 = 8;
/// `Build.VERSION_CODES.JELLY_BEAN_MR1`.
pub const JELLY_BEAN_MR1: i32 = 17;
/// `Build.VERSION_CODES.P`.
pub const P: i32 = 28;
/// `Build.VERSION_CODES.S`.
pub const S: i32 = 31;
/// `Build.VERSION_CODES.ICE_CREAM_SANDWICH`.
const ICE_CREAM_SANDWICH: i32 = 14;
/// `Build.VERSION_CODES.N`.
const N: i32 = 24;
/// `Build.VERSION_CODES.O`.
const O: i32 = 26;
/// `Build.VERSION_CODES.Q`.
const Q: i32 = 29;
/// `Build.VERSION_CODES.VANILLA_ICE_CREAM`.
const VANILLA_ICE_CREAM: i32 = 35;
/// The target SDK version of a pre-release codename
/// (`Build.VERSION_CODES.CUR_DEVELOPMENT`).
pub const CUR_DEVELOPMENT: i32 = 10_000;

/// `ActivityInfo.LAUNCH_SINGLE_TASK`.
pub const LAUNCH_SINGLE_TASK: i32 = 2;
/// `ActivityInfo.LAUNCH_SINGLE_INSTANCE`.
pub const LAUNCH_SINGLE_INSTANCE: i32 = 3;

/// Where an element stands in the document.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Location {
    /// Index of the element, in document order.
    pub element: usize,
    /// Offset of its start node.
    pub offset: u64,
    /// Line number recorded in its start node.
    pub line: u32,
}

/// The feature flags that decide whether Android reads an element: those of
/// the element and of its ancestors, each as written (`!` for a negation).
pub type Conditions = Vec<String>;

/// The target SDK version, as the package parser computes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum TargetSdk {
    /// No `uses-sdk` read yet: the package parser's initial value, 0.
    #[default]
    Initial,
    /// A version number.
    Version(i32),
    /// A pre-release codename, which Android accepts only on a matching
    /// development build and then reads as [`CUR_DEVELOPMENT`].
    Codename(String),
    /// A value DROID does not know: a reference to a resource, or a string
    /// left undecoded.
    Unresolved(Pending),
    /// A value the package parser fails on.
    Invalid,
}

impl TargetSdk {
    /// The version number.
    pub fn value(&self) -> Val<i32> {
        match self {
            Self::Initial => Val::Known(0),
            Self::Version(version) => Val::Known(*version),
            Self::Codename(_) => Val::Known(CUR_DEVELOPMENT),
            Self::Unresolved(pending) => Val::Unresolved(*pending),
            Self::Invalid => Val::Invalid("invalid SDK version"),
        }
    }

    /// The version as the report shows it.
    pub fn describe(&self) -> String {
        match self {
            Self::Initial => "0 (no uses-sdk)".to_string(),
            Self::Version(version) => version.to_string(),
            Self::Codename(codename) => codename.clone(),
            Self::Unresolved(pending) => pending.to_string(),
            Self::Invalid => "invalid".to_string(),
        }
    }

    /// Whether the version is below `level`, as a value.
    pub fn below(&self, level: i32) -> Val<bool> {
        self.value().map(|version| version < level)
    }
}

/// A default of the application or of its components that the package
/// parser derives from the target SDK version it knows when it reads them
/// (`ParsingPackageUtils.parseBaseApplication`, `parseBaseAppBasicFlags`,
/// `afterParseBaseApplication`, `ParsedProviderUtils`,
/// `ParsedMainComponentUtils`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SdkDefault {
    /// A provider without `android:exported` is exported below 17.
    ProviderExported,
    /// Without `android:usesCleartextTraffic` nor a network security
    /// configuration, cleartext traffic is permitted below 28.
    CleartextTraffic,
    /// Without `android:hardwareAccelerated`, rendering is hardware
    /// accelerated from 14.
    HardwareAccelerated,
    /// Without `android:requestLegacyExternalStorage`, the legacy storage
    /// model is requested below 29.
    RequestLegacyExternalStorage,
    /// Without `android:allowAudioPlaybackCapture`, other applications may
    /// capture the audio the application plays from 29.
    AllowAudioPlaybackCapture,
    /// Without `android:enableOnBackInvokedCallback`, the predictive back
    /// callback is enabled above 35.
    OnBackInvokedCallback,
    /// Without `android:resizeableActivity`, activities are resizeable from
    /// 24.
    ResizeableActivity,
    /// An activity without a maximum aspect ratio of its own, in an
    /// application without one, is limited to 1.86 below 26.
    MaxAspectRatio,
    /// A reference given as `android:taskAffinity` of the application is
    /// ignored below 8.
    TaskAffinityReference,
    /// A reference given as `android:process` is ignored below 8.
    ProcessReference,
}

impl SdkDefault {
    /// The attribute whose default it is.
    pub const fn attribute(self) -> &'static str {
        match self {
            Self::ProviderExported => "android:exported",
            Self::CleartextTraffic => "android:usesCleartextTraffic",
            Self::HardwareAccelerated => "android:hardwareAccelerated",
            Self::RequestLegacyExternalStorage => "android:requestLegacyExternalStorage",
            Self::AllowAudioPlaybackCapture => "android:allowAudioPlaybackCapture",
            Self::OnBackInvokedCallback => "android:enableOnBackInvokedCallback",
            Self::ResizeableActivity => "android:resizeableActivity",
            Self::MaxAspectRatio => "android:maxAspectRatio",
            Self::TaskAffinityReference => "android:taskAffinity",
            Self::ProcessReference => "android:process",
        }
    }

    /// Whether the default holds for this target SDK version: the provider
    /// is exported, cleartext is permitted, the reference is ignored, and so
    /// on.
    pub const fn holds(self, target: i32) -> bool {
        match self {
            Self::ProviderExported => target < JELLY_BEAN_MR1,
            Self::CleartextTraffic => target < P,
            Self::HardwareAccelerated => target >= ICE_CREAM_SANDWICH,
            Self::RequestLegacyExternalStorage => target < Q,
            Self::AllowAudioPlaybackCapture => target >= Q,
            Self::OnBackInvokedCallback => target > VANILLA_ICE_CREAM,
            Self::ResizeableActivity => target >= N,
            Self::MaxAspectRatio => target < O,
            Self::TaskAffinityReference | Self::ProcessReference => target < FROYO,
        }
    }

    /// The default, in words, when it holds or not.
    pub const fn describe(self, holds: bool) -> &'static str {
        match (self, holds) {
            (Self::ProviderExported, true) => "exported",
            (Self::ProviderExported, false) => "not exported",
            (Self::CleartextTraffic, true) => "permitted",
            (Self::CleartextTraffic, false) => "not permitted",
            (Self::HardwareAccelerated, true) => "accelerated",
            (Self::HardwareAccelerated, false) => "not accelerated",
            (Self::RequestLegacyExternalStorage, true) => "legacy storage requested",
            (Self::RequestLegacyExternalStorage, false) => "scoped storage",
            (Self::AllowAudioPlaybackCapture, true) => "capture allowed",
            (Self::AllowAudioPlaybackCapture, false) => "capture not allowed",
            (Self::OnBackInvokedCallback, true) => "enabled",
            (Self::OnBackInvokedCallback, false) => "not enabled",
            (Self::ResizeableActivity, true) => "resizeable",
            (Self::ResizeableActivity, false) => "not resizeable",
            (Self::MaxAspectRatio, true) => "limited to 1.86",
            (Self::MaxAspectRatio, false) => "not limited",
            (Self::TaskAffinityReference | Self::ProcessReference, true) => "reference ignored",
            (Self::TaskAffinityReference | Self::ProcessReference, false) => "reference read",
        }
    }
}

/// The kind of a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ComponentKind {
    /// `<activity>`.
    Activity,
    /// `<activity-alias>`.
    ActivityAlias,
    /// `<service>`.
    Service,
    /// `<receiver>`.
    Receiver,
    /// `<provider>`.
    Provider,
}

/// Every name that the model compares the names of the document with: the
/// elements it reads, the attributes it reads by name, and the namespace of
/// the framework. The reader tells which of them each name of the document
/// is, even when its limit leaves the name undecoded, so that no element nor
/// attribute that the package parser reads vanishes from the model.
pub const COMPARED_NAMES: &[&str] = &[
    "manifest",
    "uses-sdk",
    "application",
    "uses-permission",
    "uses-permission-sdk-23",
    "uses-permission-sdk-m",
    "permission",
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
    "intent-filter",
    "action",
    "category",
    "data",
    "meta-data",
    "grant-uri-permission",
    "path-permission",
    "package",
    "featureFlag",
    "name",
    ANDROID_NAMESPACE,
];

impl ComponentKind {
    /// The element name.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::ActivityAlias => "activity-alias",
            Self::Service => "service",
            Self::Receiver => "receiver",
            Self::Provider => "provider",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        Some(match tag {
            "activity" => Self::Activity,
            "activity-alias" => Self::ActivityAlias,
            "service" => Self::Service,
            "receiver" => Self::Receiver,
            "provider" => Self::Provider,
            _ => return None,
        })
    }

    /// Whether an intent filter without any action is dropped for this kind.
    const fn drops_filters_without_actions(self) -> bool {
        matches!(self, Self::Activity | Self::ActivityAlias | Self::Receiver)
    }
}

/// Why a component is exported or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportReason {
    /// `android:exported` says so.
    Attribute,
    /// No `android:exported`, and the component has intent filters.
    IntentFilters,
    /// No `android:exported`, and no intent filter.
    NoIntentFilters,
    /// A provider without `android:exported`: exported when the target SDK
    /// version is below 17.
    ProviderDefault,
}

/// An intent filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentFilter {
    /// Where it stands.
    pub location: Location,
    /// Feature flags that decide whether Android reads it.
    pub conditions: Conditions,
    /// Whether the package parser keeps it: filters without any action are
    /// dropped for activities, aliases and receivers.
    pub retained: bool,
    /// Actions, read by name.
    pub actions: Vec<String>,
    /// Categories, read by name.
    pub categories: Vec<String>,
    /// Actions whose name is a string that the reader left undecoded: each
    /// is an action Android reads, whatever its name.
    pub unknown_actions: Vec<Pending>,
    /// Categories whose name is a string that the reader left undecoded.
    pub unknown_categories: Vec<Pending>,
    /// Data schemes.
    pub schemes: Vec<Val<String>>,
    /// Data hosts.
    pub hosts: Vec<Val<String>>,
    /// Data paths and path patterns, as written.
    pub paths: Vec<Val<String>>,
    /// Whether MIME types are declared.
    pub has_mime_types: bool,
    /// `android:autoVerify`, read for activities and aliases only.
    pub auto_verify: Read<bool>,
}

impl IntentFilter {
    /// Whether the filter has this action, as far as DROID knows.
    pub fn has_action(&self, action: &str) -> bool {
        self.actions.iter().any(|a| a == action)
    }

    /// Whether the filter has this category, as far as DROID knows.
    pub fn has_category(&self, category: &str) -> bool {
        self.categories.iter().any(|c| c == category)
    }

    /// Whether the filter may have this action: `None` when it cannot,
    /// otherwise the actions left undecoded it depends on (none when it
    /// has it).
    pub fn may_have_action(&self, action: &str) -> Option<Vec<Pending>> {
        if self.has_action(action) {
            Some(Vec::new())
        } else if self.unknown_actions.is_empty() {
            None
        } else {
            Some(self.unknown_actions.clone())
        }
    }

    /// Whether the filter may have this category, like
    /// [`may_have_action`](Self::may_have_action).
    pub fn may_have_category(&self, category: &str) -> Option<Vec<Pending>> {
        if self.has_category(category) {
            Some(Vec::new())
        } else if self.unknown_categories.is_empty() {
            None
        } else {
            Some(self.unknown_categories.clone())
        }
    }
}

/// A component of the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// What it is.
    pub kind: ComponentKind,
    /// Where it stands.
    pub location: Location,
    /// Feature flags that decide whether Android reads it.
    pub conditions: Conditions,
    /// Its class name, as the package parser builds it from `android:name`.
    pub name: Read<Option<String>>,
    /// Whether it is exported.
    pub exported: Read<bool>,
    /// Why.
    pub export_reason: ExportReason,
    /// `android:enabled`.
    pub enabled: Read<bool>,
    /// The permission that protects it: its own, or for activities,
    /// receivers and services, that of the application. For a provider, the
    /// permission to read it.
    pub permission: Read<Option<String>>,
    /// Whether [`permission`](Self::permission) comes from the application.
    pub permission_inherited: bool,
    /// For a provider, the permission to write to it.
    pub write_permission: Read<Option<String>>,
    /// Whether [`write_permission`](Self::write_permission) comes from the
    /// application.
    pub write_permission_inherited: bool,
    /// For a provider, its authorities.
    pub authorities: Read<Option<String>>,
    /// For a provider, whether it grants URI permissions: the attribute, or a
    /// `grant-uri-permission` child with a path.
    pub grant_uri_permissions: Read<bool>,
    /// For a provider, the number of `grant-uri-permission` children with a
    /// path.
    pub grant_uri_paths: usize,
    /// For a provider, the number of `path-permission` children.
    pub path_permissions: usize,
    /// Intent filters, retained or not.
    pub intent_filters: Vec<IntentFilter>,
    /// For activities and aliases, the launch mode.
    pub launch_mode: Read<i32>,
    /// For activities and aliases, the task affinity: `None` for no affinity.
    pub task_affinity: Read<Option<String>>,
    /// For activities and aliases, whether the activity can move to the task
    /// it has an affinity for.
    pub allow_task_reparenting: Read<bool>,
    /// For an alias, the class name of its target, and whether an earlier
    /// activity has that name (otherwise the installation fails).
    pub target: Option<(Read<Option<String>>, bool)>,
}

impl Component {
    /// The intent filters that the package parser keeps.
    pub fn retained_filters(&self) -> impl Iterator<Item = &IntentFilter> {
        self.intent_filters.iter().filter(|filter| filter.retained)
    }

    /// The actions and categories left undecoded that could make the
    /// activity an entry point of the launcher when DROID does not know it
    /// to be one: empty when it is one, or when nothing unknown could make
    /// it one.
    pub fn launcher_unknowns(&self) -> Vec<Pending> {
        if self.is_launcher()
            || !matches!(
                self.kind,
                ComponentKind::Activity | ComponentKind::ActivityAlias
            )
        {
            return Vec::new();
        }
        let mut unknowns = Vec::new();
        for filter in self.retained_filters() {
            let Some(main) = filter.may_have_action("android.intent.action.MAIN") else {
                continue;
            };
            let category = filter
                .may_have_category("android.intent.category.LAUNCHER")
                .or_else(|| filter.may_have_category("android.intent.category.LEANBACK_LAUNCHER"));
            if let Some(category) = category {
                unknowns.extend(main);
                unknowns.extend(category);
            }
        }
        unknowns.sort_unstable();
        unknowns.dedup();
        unknowns
    }

    /// Whether the activity is an entry point of the launcher: a retained
    /// filter with the `MAIN` action and a launcher category.
    pub fn is_launcher(&self) -> bool {
        matches!(
            self.kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias
        ) && self.retained_filters().any(|filter| {
            filter.has_action("android.intent.action.MAIN")
                && (filter.has_category("android.intent.category.LAUNCHER")
                    || filter.has_category("android.intent.category.LEANBACK_LAUNCHER"))
        })
    }
}

/// The `application` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// Where it stands.
    pub location: Location,
    /// Feature flags that decide whether Android reads it.
    pub conditions: Conditions,
    /// The target SDK version that the package parser knows when it reaches
    /// the element, which its defaults depend on.
    pub target_sdk: TargetSdk,
    /// `android:debuggable`.
    pub debuggable: Read<bool>,
    /// `android:testOnly`.
    pub test_only: Read<bool>,
    /// `android:allowBackup`.
    pub allow_backup: Read<bool>,
    /// `android:fullBackupContent`: a resource, or `false`.
    pub full_backup_content: Read<Option<u32>>,
    /// Whether `android:fullBackupContent` is `false`.
    pub full_backup_disabled: bool,
    /// `android:dataExtractionRules`.
    pub data_extraction_rules: Read<Option<u32>>,
    /// `android:backupAgent`.
    pub backup_agent: Read<Option<String>>,
    /// `android:usesCleartextTraffic`.
    pub uses_cleartext_traffic: Read<bool>,
    /// `android:networkSecurityConfig`: the raw resource identifier.
    pub network_security_config: Read<Option<u32>>,
    /// The files that `android:networkSecurityConfig` names, resolved
    /// through the resource table; `None` without a resource table or
    /// without the attribute.
    pub network_security_files: Option<ConfigFiles>,
    /// `android:permission`.
    pub permission: Read<Option<String>>,
    /// `android:taskAffinity`, the default of its activities.
    pub task_affinity: Read<Option<String>>,
    /// `android:allowTaskReparenting`.
    pub allow_task_reparenting: Read<bool>,
    /// `android:enabled`.
    pub enabled: Read<bool>,
    /// The components, in document order.
    pub components: Vec<Component>,
    /// The defaults that depend on the target SDK version known at the
    /// application element ([`target_sdk`](Self::target_sdk)) and that apply
    /// here, each with the number of elements it applies to.
    pub sdk_defaults: Vec<(SdkDefault, usize)>,
    /// Names of `<meta-data>` elements, of the application or of its
    /// activities, that are strings left undecoded: each may be
    /// `android.max_aspect`, which would keep the default maximum aspect
    /// ratio from applying.
    pub max_aspect_unknowns: Vec<Pending>,
}

/// A permission that the application requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsesPermission {
    /// Where it stands.
    pub location: Location,
    /// Feature flags that decide whether Android reads it.
    pub conditions: Conditions,
    /// The element name: `uses-permission`, `uses-permission-sdk-23`...
    pub tag: String,
    /// The permission name: unknown when it is a string that the reader
    /// left undecoded.
    pub name: Val<String>,
    /// The name attribute.
    pub source: Option<crate::value::Source>,
    /// `android:maxSdkVersion`, if any: the request is ignored on devices
    /// with a later version.
    pub max_sdk: Option<Val<i32>>,
}

/// A permission that the application declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredPermission {
    /// Where it stands.
    pub location: Location,
    /// Feature flags that decide whether Android reads it.
    pub conditions: Conditions,
    /// The permission name, as the package parser builds it.
    pub name: Read<Option<String>>,
    /// `android:protectionLevel`, fixed like `PermissionInfo.fixProtectionLevel`.
    pub protection_level: Read<i32>,
}

/// A boolean attribute written as a string, which `TypedArray.getBoolean`
/// reads as true only for `"1"`, `"true"` and `"TRUE"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringBoolean {
    /// Where the element stands.
    pub location: Location,
    /// The element name.
    pub tag: &'static str,
    /// The attribute.
    pub source: crate::value::Source,
    /// The string, as the package parser reads it: unknown when the reader
    /// left it undecoded.
    pub text: Val<String>,
    /// What Android reads: `None` for an empty string, which leaves the
    /// default of the attribute, or for a string left undecoded.
    pub android: Option<bool>,
}

impl StringBoolean {
    /// What a lenient reader, which ignores case and blanks and knows the
    /// usual spellings, reads: `None` when it would not read a boolean.
    pub fn lenient(&self) -> Option<bool> {
        let Val::Known(text) = &self.text else {
            return None;
        };
        match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" | "y" => Some(true),
            "false" | "0" | "no" | "off" | "n" => Some(false),
            _ => None,
        }
    }

    /// Whether Android and a lenient reader read different values. A string
    /// left undecoded may be any string: it may diverge, the worst case.
    pub fn divergent(&self) -> bool {
        matches!(self.text, Val::Unresolved(_))
            || matches!((self.android, self.lenient()), (Some(android), Some(lenient)) if android != lenient)
    }
}

/// The manifest, as the package installer interprets it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestModel {
    /// Where the root element stands, if the document has one.
    pub root: Option<Location>,
    /// Whether the root element is named `manifest`; Android refuses the
    /// package otherwise.
    pub root_is_manifest: bool,
    /// `package`, read by name without namespace.
    pub package: Option<String>,
    /// Why DROID does not know the package name, when the attribute is a
    /// string that the reader left undecoded.
    pub package_pending: Option<Pending>,
    /// `android:versionCode`.
    pub version_code: Option<Val<i32>>,
    /// `android:versionName`.
    pub version_name: Option<Val<Option<String>>>,
    /// The minimum SDK version, as written.
    pub min_sdk: Option<TargetSdk>,
    /// The target SDK version, as the package ends up with it.
    pub target_sdk: TargetSdk,
    /// Where the `uses-sdk` that set it stands.
    pub uses_sdk: Option<Location>,
    /// The first `application`.
    pub application: Option<Application>,
    /// Requested permissions, without duplicates.
    pub uses_permissions: Vec<UsesPermission>,
    /// Declared permissions.
    pub permissions: Vec<DeclaredPermission>,
    /// Boolean attributes that the package parser reads and that are
    /// written as strings, in document order.
    pub string_booleans: Vec<StringBoolean>,
}

/// `ParsingUtils.buildClassName`.
pub fn build_class_name(package: &str, name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if name.starts_with('.') {
        return Some(format!("{package}{name}"));
    }
    if !name.contains('.') {
        return Some(format!("{package}.{name}"));
    }
    Some(name.to_string())
}

/// `ComponentParseUtils.buildTaskAffinityName`, without the validation that
/// makes the installation fail: absent → `default`, empty → no affinity,
/// `:x` → package + `:x`, anything else as written.
fn build_task_affinity(
    package: &str,
    package_pending: Option<Pending>,
    default: &Val<Option<String>>,
    value: Read<Option<String>>,
) -> Read<Option<String>> {
    if !value.explicit() {
        return Read {
            value: default.clone(),
            source: None,
        };
    }
    let built = match value.value {
        Val::Known(None) => default.clone(),
        Val::Known(Some(text)) if text.is_empty() => Val::Known(None),
        Val::Known(Some(text)) if text.starts_with(':') => match package_pending {
            Some(pending) => Val::Unresolved(pending),
            None => Val::Known(Some(format!("{package}{text}"))),
        },
        other => other,
    };
    Read {
        value: built,
        source: value.source,
    }
}

/// The values of a resource in every configuration of the resource table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConfigFiles {
    /// Each configuration, such as `default` or `v24`, and the value the
    /// resource has in it, such as the path of a file.
    Values(Vec<(String, String)>),
    /// The resource has more values than DROID reports.
    TooMany,
}

struct Builder<'d> {
    document: &'d XmlDocument,
    resolver: Option<&'d Resolver<'d>>,
    package: String,
    /// Why DROID does not know the package name, when it does not.
    package_pending: Option<Pending>,
    target_sdk: TargetSdk,
}

impl<'d> Builder<'d> {
    fn location(&self, index: usize) -> Location {
        let element = self.document.element(index);
        Location {
            element: index,
            offset: element.map_or(0, |e| e.offset),
            line: element.map_or(0, |e| e.line),
        }
    }

    fn name(&self, element: &Element) -> Option<&'d str> {
        self.document.string_ref(element.name)
    }

    fn attributes(&self, element: &'d Element) -> Attributes<'d> {
        Attributes::with_resolver(self.document, element, self.resolver)
    }

    /// The child elements of `element`, with their index.
    fn children(&self, element: &'d Element) -> impl Iterator<Item = (usize, &'d Element)> + 'd {
        let document = self.document;
        element
            .children
            .iter()
            .filter_map(move |child| match child {
                Child::Element(index) => document.element(*index).map(|e| (*index, e)),
                Child::Text(_) => None,
            })
    }

    /// The conditions of `element`, given those of its parent.
    fn conditions(&self, element: &'d Element, parent: &Conditions) -> Conditions {
        let mut conditions = parent.clone();
        match self
            .attributes(element)
            .by_name_value(Some(ANDROID_NAMESPACE), "featureFlag")
            .value
        {
            Val::Known(Some(flag)) => {
                let flag = flag.trim();
                if !flag.is_empty() {
                    conditions.push(flag.to_string());
                }
            }
            // The element is read whatever the flag: the worst case.
            Val::Unresolved(pending) => conditions.push(format!("unknown flag ({pending})")),
            Val::Known(None) | Val::Invalid(_) => {}
        }
        if let Some(flag) = element.feature_flag {
            let name = self.document.string_ref(flag.name).unwrap_or("?");
            conditions.push(if flag.negated {
                format!("!{name}")
            } else {
                name.to_string()
            });
        }
        conditions
    }

    fn sdk_version(&self, attributes: &Attributes<'d>, name: &str) -> Option<TargetSdk> {
        Some(match attributes.peek_sdk(name)? {
            Val::Known(Ok(version)) => TargetSdk::Version(version),
            Val::Known(Err(codename)) => TargetSdk::Codename(codename),
            Val::Unresolved(reference) => TargetSdk::Unresolved(reference),
            Val::Invalid(_) => TargetSdk::Invalid,
        })
    }
}

impl ManifestModel {
    /// Builds the model of a manifest document, references to resources
    /// left unresolved.
    pub fn new(document: &XmlDocument) -> Self {
        Self::build(document, None)
    }

    /// Builds the model of a manifest document, references to resources
    /// resolved by `resolver` where it settles them.
    pub fn with_resolver(document: &XmlDocument, resolver: &Resolver<'_>) -> Self {
        Self::build(document, Some(resolver))
    }

    fn build<'d>(document: &'d XmlDocument, resolver: Option<&'d Resolver<'d>>) -> Self {
        let mut model = Self::default();
        let Some(&root_index) = document.roots().first() else {
            return model;
        };
        let Some(root) = document.element(root_index) else {
            return model;
        };
        let root_attributes = Attributes::with_resolver(document, root, resolver);
        let package_value = root_attributes.by_name_value(None, "package").value;
        let package = package_value.known().cloned().flatten();
        let mut builder = Builder {
            document,
            resolver,
            package: package.clone().unwrap_or_default(),
            package_pending: package_value.pending(),
            target_sdk: TargetSdk::Initial,
        };
        model.package_pending = package_value.pending();
        model.root = Some(builder.location(root_index));
        model.root_is_manifest = builder.name(root) == Some("manifest");
        model.package = package;
        let version_code = root_attributes.integer("versionCode", 0);
        if version_code.explicit() {
            model.version_code = Some(version_code.value);
        }
        let version_name = root_attributes.string("versionName");
        if version_name.explicit() {
            model.version_name = Some(version_name.value);
        }

        let root_conditions = builder.conditions(root, &Vec::new());
        let mut requested = HashSet::new();
        for (index, element) in builder.children(root) {
            let conditions = builder.conditions(element, &root_conditions);
            match builder.name(element) {
                Some("uses-sdk") => {
                    let attributes = builder.attributes(element);
                    let min = builder.sdk_version(&attributes, "minSdkVersion");
                    let target = builder
                        .sdk_version(&attributes, "targetSdkVersion")
                        .or_else(|| min.clone())
                        .unwrap_or(TargetSdk::Version(1));
                    model.min_sdk = min;
                    builder.target_sdk = target.clone();
                    model.target_sdk = target;
                    model.uses_sdk = Some(builder.location(index));
                }
                Some("application") if model.application.is_none() => {
                    model.application = Some(builder.application(index, element, conditions));
                }
                Some(
                    tag @ ("uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m"),
                ) => {
                    let attributes = builder.attributes(element);
                    let name = attributes.non_resource_string("name");
                    // A name left undecoded is a permission all the same,
                    // which may be any: kept, and never merged with another.
                    let permission = match name.value {
                        Val::Known(Some(permission)) => {
                            if !requested.insert(permission.clone()) {
                                continue;
                            }
                            Val::Known(permission)
                        }
                        Val::Unresolved(pending) => Val::Unresolved(pending),
                        Val::Known(None) | Val::Invalid(_) => continue,
                    };
                    let max = attributes.integer("maxSdkVersion", i32::MAX);
                    model.uses_permissions.push(UsesPermission {
                        location: builder.location(index),
                        conditions,
                        tag: tag.to_string(),
                        name: permission,
                        source: name.source,
                        max_sdk: max.explicit().then_some(max.value),
                    });
                }
                Some("permission") => {
                    let attributes = builder.attributes(element);
                    let name = builder.class_name(&attributes);
                    let name = Read {
                        value: name
                            .value
                            .map(|name| name.map(|name| name.trim().to_string())),
                        source: name.source,
                    };
                    let level = attributes.integer("protectionLevel", 0);
                    model.permissions.push(DeclaredPermission {
                        location: builder.location(index),
                        conditions,
                        name,
                        protection_level: Read {
                            value: level.value.map(fix_protection_level),
                            source: level.source,
                        },
                    });
                }
                _ => {}
            }
        }
        model.string_booleans = string_booleans(document, model.application.as_ref());
        model
    }
}

/// The boolean attributes that the package parser reads, by element.
const APPLICATION_BOOLEANS: &[&str] = &[
    "allowBackup",
    "allowTaskReparenting",
    "debuggable",
    "enabled",
    "testOnly",
    "usesCleartextTraffic",
];

const fn component_booleans(kind: ComponentKind) -> &'static [&'static str] {
    match kind {
        ComponentKind::Activity | ComponentKind::Receiver => {
            &["allowTaskReparenting", "enabled", "exported"]
        }
        ComponentKind::ActivityAlias | ComponentKind::Service => &["enabled", "exported"],
        ComponentKind::Provider => &["enabled", "exported", "grantUriPermissions"],
    }
}

fn string_booleans(
    document: &XmlDocument,
    application: Option<&Application>,
) -> Vec<StringBoolean> {
    let mut found = Vec::new();
    let mut check = |location: &Location, tag: &'static str, names: &[&str]| {
        let Some(element) = document.element(location.element) else {
            return;
        };
        let attributes = Attributes::new(document, element);
        for name in names {
            if let Some((source, text)) = attributes.string_boolean(name) {
                let android = match &text {
                    Val::Known(text) => {
                        (!text.is_empty()).then(|| crate::value::convert_to_boolean(text, false))
                    }
                    Val::Unresolved(_) | Val::Invalid(_) => None,
                };
                found.push(StringBoolean {
                    location: location.clone(),
                    tag,
                    source,
                    text,
                    android,
                });
            }
        }
    };
    let Some(application) = application else {
        return found;
    };
    check(&application.location, "application", APPLICATION_BOOLEANS);
    for component in &application.components {
        check(
            &component.location,
            component.kind.tag(),
            component_booleans(component.kind),
        );
        if matches!(
            component.kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias
        ) {
            for filter in &component.intent_filters {
                check(&filter.location, "intent-filter", &["autoVerify"]);
            }
        }
    }
    found
}

/// `PermissionInfo.fixProtectionLevel`.
pub const fn fix_protection_level(level: i32) -> i32 {
    const SIGNATURE_OR_SYSTEM: i32 = 3;
    const SIGNATURE: i32 = 2;
    const PRIVILEGED: i32 = 0x10;
    const VENDOR_PRIVILEGED: i32 = 0x8000;
    let mut level = level;
    if level == SIGNATURE_OR_SYSTEM {
        level = SIGNATURE | PRIVILEGED;
    }
    if level & VENDOR_PRIVILEGED != 0 && level & PRIVILEGED == 0 {
        level &= !VENDOR_PRIVILEGED;
    }
    level
}

impl<'d> Builder<'d> {
    /// The values of the resource that the attribute `name` references, in
    /// every configuration: what the application reads at run time.
    fn config_files(&self, attributes: &Attributes<'d>, name: &str) -> Option<ConfigFiles> {
        let resolver = self.resolver?;
        let Val::Known(Some(resource)) = attributes.resource(name).value else {
            return None;
        };
        Some(
            resolver
                .values_in_all_configs(resource)
                .map_or(ConfigFiles::TooMany, ConfigFiles::Values),
        )
    }

    /// `android:name` turned into a class name.
    fn class_name(&self, attributes: &Attributes<'d>) -> Read<Option<String>> {
        let name = attributes.string("name");
        Read {
            value: name
                .value
                .map(|name| name.and_then(|name| build_class_name(&self.package, &name))),
            source: name.source,
        }
    }

    fn application(
        &self,
        index: usize,
        element: &'d Element,
        conditions: Conditions,
    ) -> Application {
        let attributes = self.attributes(element);
        let target_sdk = self.target_sdk.clone();
        let allow_backup = attributes.boolean("allowBackup", true);
        let cleartext_default = target_sdk.below(P);
        let task_affinity = if target_sdk.value().known().is_some_and(|&v| v < FROYO) {
            attributes.non_resource_string("taskAffinity")
        } else {
            attributes.string("taskAffinity")
        };
        let task_affinity = build_task_affinity(
            &self.package,
            self.package_pending,
            &self
                .package_pending
                .map_or_else(|| Val::Known(Some(self.package.clone())), Val::Unresolved),
            task_affinity,
        );
        let mut application = Application {
            location: self.location(index),
            conditions,
            target_sdk: target_sdk.clone(),
            debuggable: attributes.boolean("debuggable", false),
            test_only: attributes.boolean("testOnly", false),
            full_backup_content: attributes.resource("fullBackupContent"),
            full_backup_disabled: attributes.is_false_boolean("fullBackupContent"),
            data_extraction_rules: attributes.resource("dataExtractionRules"),
            backup_agent: attributes.string("backupAgent"),
            allow_backup,
            uses_cleartext_traffic: attributes
                .boolean_or("usesCleartextTraffic", &cleartext_default),
            network_security_config: attributes.resource("networkSecurityConfig"),
            network_security_files: self.config_files(&attributes, "networkSecurityConfig"),
            permission: attributes.string("permission"),
            task_affinity,
            allow_task_reparenting: attributes.boolean("allowTaskReparenting", false),
            enabled: attributes.boolean("enabled", true),
            components: Vec::new(),
            sdk_defaults: Vec::new(),
            max_aspect_unknowns: Vec::new(),
        };
        // A boolean takes its default when the value read depends on it.
        let defaulted =
            |name: &str| attributes.boolean(name, true) != attributes.boolean(name, false);
        let is_reference = |attributes: &Attributes<'_>, name: &str| {
            matches!(attributes.resource(name).value, Val::Known(Some(_)))
        };
        let max_aspect_meta = |element: &'d Element| {
            self.children(element).any(|(_, child)| {
                self.name(child) == Some("meta-data")
                    && self.attributes(child).string("name").value
                        == Val::Known(Some("android.max_aspect".to_string()))
            })
        };
        // A name left undecoded may be `android.max_aspect`: the default is
        // counted as applying, the worst case, and the name recorded.
        let meta_unknowns = |element: &'d Element| -> Vec<Pending> {
            self.children(element)
                .filter(|(_, child)| self.name(child) == Some("meta-data"))
                .filter_map(|(_, child)| self.attributes(child).string("name").value.pending())
                .collect()
        };
        let mut max_aspect_unknowns = meta_unknowns(element);
        let mut counts: Vec<(SdkDefault, usize)> = Vec::new();
        let mut count = |default: SdkDefault, applies: bool| {
            if applies {
                match counts.iter_mut().find(|(d, _)| *d == default) {
                    Some((_, n)) => *n = n.saturating_add(1),
                    None => counts.push((default, 1)),
                }
            }
        };
        count(
            SdkDefault::CleartextTraffic,
            defaulted("usesCleartextTraffic") && !attributes.has_value("networkSecurityConfig"),
        );
        count(
            SdkDefault::HardwareAccelerated,
            defaulted("hardwareAccelerated"),
        );
        count(
            SdkDefault::RequestLegacyExternalStorage,
            defaulted("requestLegacyExternalStorage"),
        );
        count(
            SdkDefault::AllowAudioPlaybackCapture,
            defaulted("allowAudioPlaybackCapture"),
        );
        count(
            SdkDefault::OnBackInvokedCallback,
            defaulted("enableOnBackInvokedCallback"),
        );
        count(
            SdkDefault::ResizeableActivity,
            !attributes.has_value("resizeableActivity"),
        );
        count(
            SdkDefault::TaskAffinityReference,
            is_reference(&attributes, "taskAffinity"),
        );
        count(
            SdkDefault::ProcessReference,
            is_reference(&attributes, "process"),
        );
        let application_aspect = attributes.has_value("maxAspectRatio") || max_aspect_meta(element);
        for (_, child) in self.children(element) {
            let Some(kind) = self.name(child).and_then(ComponentKind::from_tag) else {
                continue;
            };
            let child_attributes = self.attributes(child);
            if kind != ComponentKind::ActivityAlias {
                count(
                    SdkDefault::ProcessReference,
                    is_reference(&child_attributes, "process"),
                );
            }
            let applies = kind == ComponentKind::Activity
                && !application_aspect
                && !child_attributes.has_value("maxAspectRatio")
                && !max_aspect_meta(child);
            if applies {
                max_aspect_unknowns.extend(meta_unknowns(child));
            }
            count(SdkDefault::MaxAspectRatio, applies);
        }
        application.max_aspect_unknowns = max_aspect_unknowns;
        let mut activities: HashMap<String, usize> = HashMap::new();
        for (child_index, child) in self.children(element) {
            let Some(kind) = self.name(child).and_then(ComponentKind::from_tag) else {
                continue;
            };
            let child_conditions = self.conditions(child, &application.conditions);
            let component = self.component(
                kind,
                child_index,
                child,
                child_conditions,
                &application,
                &activities,
            );
            if matches!(kind, ComponentKind::Activity | ComponentKind::ActivityAlias)
                && let Some(name) = component.name.value.known().cloned().flatten()
            {
                activities
                    .entry(name)
                    .or_insert(application.components.len());
            }
            application.components.push(component);
        }
        let providers = application
            .components
            .iter()
            .filter(|component| component.export_reason == ExportReason::ProviderDefault)
            .count();
        if providers > 0 {
            counts.insert(0, (SdkDefault::ProviderExported, providers));
        }
        counts.sort_unstable();
        application.sdk_defaults = counts;
        application
    }

    fn component(
        &self,
        kind: ComponentKind,
        index: usize,
        element: &'d Element,
        conditions: Conditions,
        application: &Application,
        activities: &HashMap<String, usize>,
    ) -> Component {
        let attributes = self.attributes(element);
        let target_sdk = &self.target_sdk;
        let name = self.class_name(&attributes);
        let filters: Vec<IntentFilter> = self
            .children(element)
            .filter(|(_, child)| self.name(child) == Some("intent-filter"))
            .map(|(child_index, child)| {
                let filter_conditions = self.conditions(child, &conditions);
                self.intent_filter(kind, child_index, child, filter_conditions)
            })
            .collect();
        let has_filters = filters.iter().any(|filter| filter.retained);
        let (exported, export_reason) = if kind == ComponentKind::Provider {
            let read = attributes.boolean_or("exported", &target_sdk.below(JELLY_BEAN_MR1));
            let reason = if attributes.has_value("exported") {
                ExportReason::Attribute
            } else {
                ExportReason::ProviderDefault
            };
            (read, reason)
        } else if attributes.has_value("exported") {
            (
                attributes.boolean("exported", false),
                ExportReason::Attribute,
            )
        } else if has_filters {
            (Read::default_value(true), ExportReason::IntentFilters)
        } else {
            (Read::default_value(false), ExportReason::NoIntentFilters)
        };

        let own = attributes.string("permission");
        let inherit = |own: Read<Option<String>>| -> (Read<Option<String>>, bool) {
            if kind != ComponentKind::ActivityAlias && own.value == Val::Known(None) {
                let inherited = application.permission.clone();
                let from_application = inherited.value != Val::Known(None);
                (inherited, from_application)
            } else {
                (own, false)
            }
        };
        let (permission, permission_inherited, write_permission, write_permission_inherited) =
            if kind == ComponentKind::Provider {
                let read = attributes.string("readPermission");
                let read = if read.value == Val::Known(None) {
                    own.clone()
                } else {
                    read
                };
                let write = attributes.string("writePermission");
                let write = if write.value == Val::Known(None) {
                    own
                } else {
                    write
                };
                let (read, read_inherited) = inherit(read);
                let (write, write_inherited) = inherit(write);
                (read, read_inherited, write, write_inherited)
            } else {
                let (permission, inherited) = inherit(own);
                (permission, inherited, Read::default_value(None), false)
            };

        let mut grant_uri_paths = 0usize;
        let mut path_permissions = 0usize;
        if kind == ComponentKind::Provider {
            for (_, child) in self.children(element) {
                let child_attributes = self.attributes(child);
                match self.name(child) {
                    Some("grant-uri-permission") => {
                        let has_path = [
                            "pathAdvancedPattern",
                            "pathPattern",
                            "pathPrefix",
                            "pathSuffix",
                            "path",
                        ]
                        .iter()
                        .any(|path| child_attributes.string(path).value != Val::Known(None));
                        if has_path {
                            grant_uri_paths = grant_uri_paths.saturating_add(1);
                        }
                    }
                    Some("path-permission") => {
                        path_permissions = path_permissions.saturating_add(1)
                    }
                    _ => {}
                }
            }
        }
        let grant_attribute = attributes.boolean("grantUriPermissions", false);
        let grant_uri_permissions = if grant_uri_paths > 0 {
            Read {
                value: Val::Known(true),
                source: grant_attribute.source,
            }
        } else {
            grant_attribute
        };

        let is_activity = matches!(kind, ComponentKind::Activity | ComponentKind::ActivityAlias);
        let mut launch_mode = if kind == ComponentKind::Activity {
            attributes.integer("launchMode", 0)
        } else {
            Read::default_value(0)
        };
        let mut task_affinity =
            if kind == ComponentKind::Activity || kind == ComponentKind::Receiver {
                build_task_affinity(
                    &self.package,
                    self.package_pending,
                    &application.task_affinity.value,
                    attributes.string("taskAffinity"),
                )
            } else {
                Read::default_value(None)
            };
        let mut allow_task_reparenting =
            if kind == ComponentKind::Activity || kind == ComponentKind::Receiver {
                attributes.boolean_or(
                    "allowTaskReparenting",
                    &application.allow_task_reparenting.value,
                )
            } else {
                Read::default_value(false)
            };
        let mut target = None;
        if kind == ComponentKind::ActivityAlias {
            let target_name = self.class_name_of(&attributes, "targetActivity");
            let found = target_name
                .value
                .known()
                .cloned()
                .flatten()
                .and_then(|name| activities.get(&name).copied())
                .and_then(|position| application.components.get(position));
            if let Some(found) = found {
                launch_mode = found.launch_mode.clone();
                task_affinity = found.task_affinity.clone();
                allow_task_reparenting = found.allow_task_reparenting.clone();
            }
            target = Some((target_name, found.is_some()));
        }
        if !is_activity {
            launch_mode = Read::default_value(0);
        }

        Component {
            kind,
            location: self.location(index),
            conditions,
            name,
            exported,
            export_reason,
            enabled: attributes.boolean("enabled", true),
            permission,
            permission_inherited,
            write_permission,
            write_permission_inherited,
            authorities: if kind == ComponentKind::Provider {
                attributes.string("authorities")
            } else {
                Read::default_value(None)
            },
            grant_uri_permissions,
            grant_uri_paths,
            path_permissions,
            intent_filters: filters,
            launch_mode,
            task_affinity,
            allow_task_reparenting,
            target,
        }
    }

    fn class_name_of(&self, attributes: &Attributes<'d>, name: &str) -> Read<Option<String>> {
        let read = attributes.string(name);
        Read {
            value: read
                .value
                .map(|value| value.and_then(|value| build_class_name(&self.package, &value))),
            source: read.source,
        }
    }

    fn intent_filter(
        &self,
        kind: ComponentKind,
        index: usize,
        element: &'d Element,
        conditions: Conditions,
    ) -> IntentFilter {
        let attributes = self.attributes(element);
        let mut filter = IntentFilter {
            location: self.location(index),
            conditions,
            retained: true,
            actions: Vec::new(),
            categories: Vec::new(),
            unknown_actions: Vec::new(),
            unknown_categories: Vec::new(),
            schemes: Vec::new(),
            hosts: Vec::new(),
            paths: Vec::new(),
            has_mime_types: false,
            auto_verify: if matches!(kind, ComponentKind::Activity | ComponentKind::ActivityAlias) {
                attributes.boolean("autoVerify", false)
            } else {
                Read::default_value(false)
            },
        };
        let push = |list: &mut Vec<Val<String>>, read: Read<Option<String>>| match read.value {
            Val::Known(Some(value)) => list.push(Val::Known(value)),
            Val::Known(None) => {}
            Val::Unresolved(reference) => list.push(Val::Unresolved(reference)),
            Val::Invalid(reason) => list.push(Val::Invalid(reason)),
        };
        for (_, child) in self.children(element) {
            let child_attributes = self.attributes(child);
            match self.name(child) {
                Some("action") => {
                    match child_attributes
                        .by_name_value(Some(ANDROID_NAMESPACE), "name")
                        .value
                    {
                        Val::Known(Some(action)) => filter.actions.push(action),
                        Val::Unresolved(pending) => filter.unknown_actions.push(pending),
                        Val::Known(None) | Val::Invalid(_) => {}
                    }
                }
                Some("category") => {
                    match child_attributes
                        .by_name_value(Some(ANDROID_NAMESPACE), "name")
                        .value
                    {
                        Val::Known(Some(category)) => filter.categories.push(category),
                        Val::Unresolved(pending) => filter.unknown_categories.push(pending),
                        Val::Known(None) | Val::Invalid(_) => {}
                    }
                }
                Some("data") => {
                    push(&mut filter.schemes, child_attributes.string("scheme"));
                    push(&mut filter.hosts, child_attributes.string("host"));
                    for path in [
                        "path",
                        "pathPrefix",
                        "pathPattern",
                        "pathAdvancedPattern",
                        "pathSuffix",
                    ] {
                        push(&mut filter.paths, child_attributes.string(path));
                    }
                    if child_attributes.string("mimeType").value != Val::Known(None) {
                        filter.has_mime_types = true;
                    }
                }
                _ => {}
            }
        }
        // An action left undecoded is an action all the same.
        filter.retained = !(kind.drops_filters_without_actions()
            && filter.actions.is_empty()
            && filter.unknown_actions.is_empty());
        filter
    }
}
