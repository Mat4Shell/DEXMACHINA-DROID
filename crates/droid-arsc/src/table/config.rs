// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Resource configurations (`ResTable_config`), and their selection for the
//! configuration that the package installer sets.

use std::fmt::{self, Write as _};

use droid_strings::bytes::{u8_at, u16_at, u32_at};

/// Size of a configuration in memory: Android copies at most this many bytes
/// of the configuration of a type, and sets the rest to zero.
pub const CONFIG_LEN: u64 = 64;

const DENSITY_MEDIUM: u16 = 160;
const DENSITY_ANY: u16 = 0xfffe;
const MASK_KEYSHIDDEN: u8 = 0x03;
const MASK_NAVHIDDEN: u8 = 0x0c;
const MASK_SCREENSIZE: u8 = 0x0f;
const MASK_SCREENLONG: u8 = 0x30;
const MASK_LAYOUTDIR: u8 = 0xc0;
const MASK_UI_MODE_TYPE: u8 = 0x0f;
const MASK_UI_MODE_NIGHT: u8 = 0x30;
const MASK_SCREENROUND: u8 = 0x03;
const MASK_WIDE_COLOR_GAMUT: u8 = 0x03;
const MASK_HDR: u8 = 0x0c;

/// The version of Android a configuration is selected for: the only part of
/// the configuration that the package installer sets
/// (`Build.VERSION.RESOURCES_SDK_INT_FULL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version {
    /// The SDK version, such as 37.
    pub sdk: u16,
    /// The minor version of that SDK version.
    pub minor: u16,
}

impl Version {
    /// Android 17, the version of the reference: the latest public security
    /// branch of the Android Open Source Project.
    pub const REFERENCE: Self = Self { sdk: 37, minor: 0 };
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.minor == 0 {
            write!(f, "API {}", self.sdk)
        } else {
            write!(f, "API {}.{}", self.sdk, self.minor)
        }
    }
}

/// A resource configuration, as Android holds it in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Config {
    /// The size declared in the file.
    pub declared_size: u32,
    pub mcc: u16,
    pub mnc: u16,
    pub language: [u8; 2],
    pub country: [u8; 2],
    pub orientation: u8,
    pub touchscreen: u8,
    pub density: u16,
    pub keyboard: u8,
    pub navigation: u8,
    pub input_flags: u8,
    pub grammatical_inflection: u8,
    pub screen_width: u16,
    pub screen_height: u16,
    pub sdk_version: u16,
    pub minor_version: u16,
    pub screen_layout: u8,
    pub ui_mode: u8,
    pub smallest_screen_width_dp: u16,
    pub screen_width_dp: u16,
    pub screen_height_dp: u16,
    pub locale_script: [u8; 4],
    pub locale_variant: [u8; 8],
    pub screen_layout2: u8,
    pub color_mode: u8,
    pub locale_numbering_system: [u8; 8],
}

impl Config {
    /// Reads a configuration the way `ResTable_config::copyFromDtoH` copies
    /// it: `min(size, 64)` bytes from `offset`, the rest zero. Bytes past the
    /// end of `data` read as zero. Returns the configuration and whether
    /// Android reads bytes past the end of `data`.
    pub fn read(data: &[u8], offset: u64) -> (Self, bool) {
        let declared_size = u32_at(data, offset).unwrap_or(0);
        let copied = u64::from(declared_size).min(CONFIG_LEN);
        let available = u64::try_from(data.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(offset);
        let past_end = copied > available;
        let at = |field: u64, len: u64| -> bool { field.saturating_add(len) <= copied };
        let byte = |field: u64| -> u8 {
            if at(field, 1) {
                u8_at(data, offset.saturating_add(field)).unwrap_or(0)
            } else {
                0
            }
        };
        let half = |field: u64| -> u16 {
            if at(field, 2) {
                u16_at(data, offset.saturating_add(field)).unwrap_or(0)
            } else {
                // A copy that ends inside a field keeps its low byte.
                u16::from(byte(field))
            }
        };
        let bytes = |field: u64| -> [u8; 2] { [byte(field), byte(field.saturating_add(1))] };
        let mut script = [0; 4];
        for (i, slot) in (0u64..).zip(script.iter_mut()) {
            *slot = byte(36u64.saturating_add(i));
        }
        let mut variant = [0; 8];
        for (i, slot) in (0u64..).zip(variant.iter_mut()) {
            *slot = byte(40u64.saturating_add(i));
        }
        let mut numbering = [0; 8];
        for (i, slot) in (0u64..).zip(numbering.iter_mut()) {
            *slot = byte(53u64.saturating_add(i));
        }
        let config = Self {
            declared_size,
            mcc: half(4),
            mnc: half(6),
            language: bytes(8),
            country: bytes(10),
            orientation: byte(12),
            touchscreen: byte(13),
            density: half(14),
            keyboard: byte(16),
            navigation: byte(17),
            input_flags: byte(18),
            grammatical_inflection: byte(19),
            screen_width: half(20),
            screen_height: half(22),
            sdk_version: half(24),
            minor_version: half(26),
            screen_layout: byte(28),
            ui_mode: byte(29),
            smallest_screen_width_dp: half(30),
            screen_width_dp: half(32),
            screen_height_dp: half(34),
            locale_script: script,
            locale_variant: variant,
            screen_layout2: byte(48),
            color_mode: byte(49),
            locale_numbering_system: numbering,
        };
        (config, past_end)
    }

    const fn has_locale(&self) -> bool {
        self.language[0] != 0
            || self.language[1] != 0
            || self.country[0] != 0
            || self.country[1] != 0
    }

    /// Whether the configuration qualifies anything but the density and the
    /// version, as far as `ResTable_config::match` looks.
    pub const fn qualifies_more_than_version(&self) -> bool {
        self.mcc != 0
            || self.mnc != 0
            || self.has_locale()
            || self.grammatical_inflection != 0
            || self.screen_layout & (MASK_LAYOUTDIR | MASK_SCREENSIZE | MASK_SCREENLONG) != 0
            || self.ui_mode & (MASK_UI_MODE_TYPE | MASK_UI_MODE_NIGHT) != 0
            || self.smallest_screen_width_dp != 0
            || self.screen_layout2 & MASK_SCREENROUND != 0
            || self.color_mode & (MASK_HDR | MASK_WIDE_COLOR_GAMUT) != 0
            || self.screen_width_dp != 0
            || self.screen_height_dp != 0
            || self.orientation != 0
            || self.touchscreen != 0
            || self.input_flags & (MASK_KEYSHIDDEN | MASK_NAVHIDDEN) != 0
            || self.keyboard != 0
            || self.navigation != 0
            || self.screen_width != 0
            || self.screen_height != 0
    }

    /// `ResTable_config::match` against the configuration of the package
    /// installer for `device`: every field zero but the version.
    pub const fn matches_installer(&self, device: Version) -> bool {
        if self.qualifies_more_than_version() {
            return false;
        }
        self.matches_version(device)
    }

    /// The part of `ResTable_config::match` about the version.
    pub const fn matches_version(&self, device: Version) -> bool {
        if self.sdk_version != 0 && self.sdk_version > device.sdk {
            return false;
        }
        if self.minor_version != 0 {
            if self.sdk_version == 0 {
                return false;
            }
            if self.sdk_version == device.sdk && self.minor_version > device.minor {
                return false;
            }
        }
        true
    }

    /// `ResTable_config::isBetterThan(other, installer)`, for two
    /// configurations that match the configuration of the installer: only
    /// the density and then the version decide.
    pub const fn better_for_installer(&self, other: &Self) -> bool {
        if self.density != other.density {
            let this = if self.density == 0 {
                DENSITY_MEDIUM
            } else {
                self.density
            };
            let that = if other.density == 0 {
                DENSITY_MEDIUM
            } else {
                other.density
            };
            if this == DENSITY_ANY {
                return true;
            }
            if that == DENSITY_ANY {
                return false;
            }
            let (low, high, bigger) = if that > this {
                (this, that, false)
            } else {
                (that, this, true)
            };
            // The requested density is 160: the installer sets none.
            let requested = DENSITY_MEDIUM as u32;
            let (low, high) = (low as u32, high as u32);
            return if requested >= high {
                bigger
            } else if low >= requested {
                !bigger
            } else if low
                .saturating_mul(2)
                .saturating_sub(requested)
                .saturating_mul(high)
                > requested.saturating_mul(requested)
            {
                // Scaling down counts as twice better than scaling up.
                !bigger
            } else {
                bigger
            };
        }
        if self.sdk_version != other.sdk_version {
            return self.sdk_version > other.sdk_version;
        }
        if self.minor_version != other.minor_version {
            return self.minor_version > other.minor_version;
        }
        false
    }

    /// Whether the configuration has no qualifier at all.
    pub fn is_default(&self) -> bool {
        Self {
            declared_size: self.declared_size,
            ..Self::default()
        } == *self
    }

    /// The version this configuration is qualified with, if any.
    pub const fn version(&self) -> Option<Version> {
        if self.sdk_version == 0 && self.minor_version == 0 {
            None
        } else {
            Some(Version {
                sdk: self.sdk_version,
                minor: self.minor_version,
            })
        }
    }
}

fn push_code(out: &mut String, code: [u8; 2]) {
    for byte in code {
        if byte != 0 {
            out.push(if byte.is_ascii_alphanumeric() {
                char::from(byte)
            } else {
                '?'
            });
        }
    }
}

impl fmt::Display for Config {
    /// The qualifiers, in the order and with the names of resource
    /// directories for the common ones, such as `fr-rCA-hdpi-v31`; the
    /// others as `name=value`. `default` for no qualifier.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if self.mcc != 0 {
            parts.push(format!("mcc{}", self.mcc));
        }
        if self.mnc != 0 {
            parts.push(format!("mnc{}", self.mnc));
        }
        if self.language != [0, 0] {
            let mut part = String::new();
            push_code(&mut part, self.language);
            if self.language[0] & 0x80 != 0 {
                part = format!("lang={:02x}{:02x}", self.language[0], self.language[1]);
            }
            parts.push(part);
        }
        if self.country != [0, 0] {
            let mut part = "r".to_string();
            push_code(&mut part, self.country);
            if self.country[0] & 0x80 != 0 {
                part = format!("region={:02x}{:02x}", self.country[0], self.country[1]);
            }
            parts.push(part);
        }
        let mut other = |name: &str, value: u32| {
            if value != 0 {
                parts.push(format!("{name}={value}"));
            }
        };
        other("grammaticalGender", u32::from(self.grammatical_inflection));
        other("screenLayout", u32::from(self.screen_layout));
        other("smallestWidthDp", u32::from(self.smallest_screen_width_dp));
        other("widthDp", u32::from(self.screen_width_dp));
        other("heightDp", u32::from(self.screen_height_dp));
        other("screenLayout2", u32::from(self.screen_layout2));
        other("colorMode", u32::from(self.color_mode));
        other("orientation", u32::from(self.orientation));
        other("uiMode", u32::from(self.ui_mode));
        let density = match self.density {
            0 => None,
            120 => Some("ldpi".to_string()),
            160 => Some("mdpi".to_string()),
            213 => Some("tvdpi".to_string()),
            240 => Some("hdpi".to_string()),
            320 => Some("xhdpi".to_string()),
            480 => Some("xxhdpi".to_string()),
            640 => Some("xxxhdpi".to_string()),
            0xfffe => Some("anydpi".to_string()),
            0xffff => Some("nodpi".to_string()),
            density => Some(format!("{density}dpi")),
        };
        parts.extend(density);
        let mut other = |name: &str, value: u32| {
            if value != 0 {
                parts.push(format!("{name}={value}"));
            }
        };
        other("touchscreen", u32::from(self.touchscreen));
        other("inputFlags", u32::from(self.input_flags));
        other("keyboard", u32::from(self.keyboard));
        other("navigation", u32::from(self.navigation));
        if self.screen_width != 0 || self.screen_height != 0 {
            parts.push(format!("{}x{}", self.screen_width, self.screen_height));
        }
        if self.sdk_version != 0 || self.minor_version != 0 {
            if self.minor_version == 0 {
                parts.push(format!("v{}", self.sdk_version));
            } else {
                parts.push(format!("v{}.{}", self.sdk_version, self.minor_version));
            }
        }
        if parts.is_empty() {
            return f.write_str("default");
        }
        let mut out = String::new();
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                out.push('-');
            }
            let _ = out.write_str(part);
        }
        f.write_str(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(f: impl FnOnce(&mut Config)) -> Config {
        let mut config = Config::default();
        f(&mut config);
        config
    }

    #[test]
    fn installer_matches_density_and_version_only() {
        let device = Version { sdk: 37, minor: 0 };
        assert!(Config::default().matches_installer(device));
        assert!(config(|c| c.density = 480).matches_installer(device));
        assert!(config(|c| c.sdk_version = 37).matches_installer(device));
        assert!(!config(|c| c.sdk_version = 38).matches_installer(device));
        assert!(!config(|c| c.minor_version = 1).matches_installer(device));
        assert!(
            !config(|c| {
                c.sdk_version = 37;
                c.minor_version = 1;
            })
            .matches_installer(device)
        );
        assert!(
            config(|c| {
                c.sdk_version = 36;
                c.minor_version = 1;
            })
            .matches_installer(device)
        );
        assert!(!config(|c| c.language = *b"fr").matches_installer(device));
        assert!(!config(|c| c.orientation = 1).matches_installer(device));
        // Fields that `match` does not look at.
        assert!(config(|c| c.locale_script = *b"Latn").matches_installer(device));
        assert!(config(|c| c.ui_mode = 0x40).matches_installer(device));
    }

    #[test]
    fn installer_prefers_density_then_version() {
        let default = Config::default();
        let v31 = config(|c| c.sdk_version = 31);
        let hdpi = config(|c| c.density = 240);
        let ldpi = config(|c| c.density = 120);
        let any = config(|c| c.density = DENSITY_ANY);
        assert!(v31.better_for_installer(&default));
        assert!(!default.better_for_installer(&v31));
        // A requested density of 160 prefers scaling down a higher one.
        assert!(hdpi.better_for_installer(&ldpi));
        let density_140 = config(|c| c.density = 140);
        assert!(density_140.better_for_installer(&hdpi));
        // No density counts as 160, an exact match.
        assert!(v31.better_for_installer(&hdpi));
        assert!(!hdpi.better_for_installer(&v31));
        assert!(any.better_for_installer(&hdpi));
        // 0 counts as 160: the candidate wins.
        let mdpi = config(|c| c.density = 160);
        assert!(mdpi.better_for_installer(&default));
        assert!(default.better_for_installer(&mdpi));
    }

    #[test]
    fn reads_a_short_copy() {
        let mut data = vec![0u8; 64];
        data[0] = 28;
        data[24] = 31;
        data[14] = 240;
        let (config, past_end) = Config::read(&data, 0);
        assert!(!past_end);
        assert_eq!(config.sdk_version, 31);
        assert_eq!(config.density, 240);
        data[0] = 20;
        let (config, _) = Config::read(&data, 0);
        assert_eq!(config.sdk_version, 0);
        let (_, past_end) = Config::read(&data[..20], 0);
        assert!(!past_end);
        let (_, past_end) = Config::read(&data[..16], 0);
        assert!(past_end);
        data[0] = 64;
        let (_, past_end) = Config::read(&data[..32], 0);
        assert!(past_end);
        assert_eq!(config.to_string(), "hdpi");
    }
}
