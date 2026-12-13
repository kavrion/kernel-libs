// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

//! Minimal semantic-version parsing for module dependencies.
//!
//! KMA dependency ranges use a small, allocation-free subset of semver:
//!
//! - one to three dot-separated numeric components (`1`, `1.2`, `1.2.3`);
//! - operators `^`, `~`, `>=`, `<=`, `>`, `<` and `=`;
//! - a bare version is treated as `^version` (Cargo convention);
//! - pre-release and build-metadata suffixes are rejected.
//!
//! Missing components are zero: `>=1.2` means `>=1.2.0`. Operator semantics:
//!
//! - `^1.2.3` -> `>=1.2.3`, `<2.0.0`; `^0.2.3` -> `<0.3.0`; `^0.0.3` -> `<0.0.4`;
//! - `~1.2.3` -> `<1.3.0`; `~1.2` -> `<1.3.0`; `~1` -> `<2.0.0`;
//! - `=` compares against the zero-padded version exactly.

use core::fmt;

/// A parsed semantic version without pre-release or build metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// Major component.
    pub major: u32,
    /// Minor component.
    pub minor: u32,
    /// Patch component.
    pub patch: u32,
}

impl Version {
    /// Builds a version from its three components.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses `major[.minor[.patch]]` without pre-release or build metadata.
    pub fn parse(text: &str) -> Result<Self, SemverError> {
        parse_components(text.trim()).map(|(version, _)| version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Comparison operator of a dependency requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionOp {
    /// `^`: compatible within the leftmost non-zero component.
    Caret,
    /// `~`: compatible within the specified major (and minor).
    Tilde,
    /// `>=`.
    GreaterOrEqual,
    /// `<=`.
    LessOrEqual,
    /// `>`.
    Greater,
    /// `<`.
    Less,
    /// `=`.
    Exact,
}

/// A parsed dependency requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionReq {
    /// Comparison operator.
    pub op: VersionOp,
    /// Zero-padded reference version.
    pub version: Version,
    /// Number of components supplied by the author (1, 2 or 3).
    pub precision: u8,
}

impl VersionReq {
    /// Parses an operator plus a one-to-three component version.
    pub fn parse(text: &str) -> Result<Self, SemverError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(SemverError::Empty);
        }
        let (op, rest) = if let Some(rest) = text.strip_prefix(">=") {
            (VersionOp::GreaterOrEqual, rest)
        } else if let Some(rest) = text.strip_prefix("<=") {
            (VersionOp::LessOrEqual, rest)
        } else if let Some(rest) = text.strip_prefix('^') {
            (VersionOp::Caret, rest)
        } else if let Some(rest) = text.strip_prefix('~') {
            (VersionOp::Tilde, rest)
        } else if let Some(rest) = text.strip_prefix('>') {
            (VersionOp::Greater, rest)
        } else if let Some(rest) = text.strip_prefix('<') {
            (VersionOp::Less, rest)
        } else if let Some(rest) = text.strip_prefix('=') {
            (VersionOp::Exact, rest)
        } else {
            (VersionOp::Caret, text)
        };
        let (version, precision) = parse_components(rest.trim())?;
        Ok(Self {
            op,
            version,
            precision,
        })
    }

    /// Returns whether `version` satisfies this requirement.
    pub fn matches(&self, version: &Version) -> bool {
        match self.op {
            VersionOp::Caret => caret_matches(self.version, self.precision, *version),
            VersionOp::Tilde => tilde_matches(self.version, self.precision, *version),
            VersionOp::GreaterOrEqual => *version >= self.version,
            VersionOp::LessOrEqual => *version <= self.version,
            VersionOp::Greater => *version > self.version,
            VersionOp::Less => *version < self.version,
            VersionOp::Exact => *version == self.version,
        }
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = match self.op {
            VersionOp::Caret => "^",
            VersionOp::Tilde => "~",
            VersionOp::GreaterOrEqual => ">=",
            VersionOp::LessOrEqual => "<=",
            VersionOp::Greater => ">",
            VersionOp::Less => "<",
            VersionOp::Exact => "=",
        };
        write!(f, "{op}{}", self.version)
    }
}

/// Error produced while parsing a version or a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SemverError {
    /// The input is empty or only whitespace.
    Empty,
    /// A component is empty or contains a non-digit.
    BadVersion,
    /// A numeric component has a leading zero.
    LeadingZero,
    /// More than three dot-separated components.
    TooManyComponents,
    /// A numeric component does not fit in `u32`.
    Overflow,
    /// Pre-release suffixes (`-alpha`) are not supported.
    PrereleaseUnsupported,
    /// Build metadata (`+build`) is not supported.
    BuildMetadataUnsupported,
}

impl fmt::Display for SemverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty version"),
            Self::BadVersion => f.write_str("invalid version"),
            Self::LeadingZero => f.write_str("version component has a leading zero"),
            Self::TooManyComponents => f.write_str("too many version components"),
            Self::Overflow => f.write_str("version component overflow"),
            Self::PrereleaseUnsupported => f.write_str("pre-release versions are not supported"),
            Self::BuildMetadataUnsupported => f.write_str("build metadata is not supported"),
        }
    }
}

impl core::error::Error for SemverError {}

fn parse_components(text: &str) -> Result<(Version, u8), SemverError> {
    if text.is_empty() {
        return Err(SemverError::Empty);
    }
    if text.contains('-') {
        return Err(SemverError::PrereleaseUnsupported);
    }
    if text.contains('+') {
        return Err(SemverError::BuildMetadataUnsupported);
    }
    let mut version = Version::new(0, 0, 0);
    let mut precision = 0u8;
    for component in text.split('.') {
        if precision == 3 {
            return Err(SemverError::TooManyComponents);
        }
        if component.is_empty() {
            return Err(SemverError::BadVersion);
        }
        if component.len() > 1 && component.starts_with('0') {
            return Err(SemverError::LeadingZero);
        }
        if !component.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(SemverError::BadVersion);
        }
        let value = component
            .parse::<u32>()
            .map_err(|_| SemverError::Overflow)?;
        match precision {
            0 => version.major = value,
            1 => version.minor = value,
            _ => version.patch = value,
        }
        precision += 1;
    }
    Ok((version, precision))
}

fn caret_matches(base: Version, precision: u8, candidate: Version) -> bool {
    if candidate < base {
        return false;
    }
    if base.major != 0 {
        candidate.major == base.major
    } else if precision == 1 {
        candidate.major == 0
    } else if base.minor != 0 {
        candidate.major == 0 && candidate.minor == base.minor
    } else if precision == 2 {
        candidate.major == 0 && candidate.minor == 0
    } else {
        candidate.major == 0 && candidate.minor == 0 && candidate.patch == base.patch
    }
}

fn tilde_matches(base: Version, precision: u8, candidate: Version) -> bool {
    if candidate < base {
        return false;
    }
    if precision <= 1 {
        candidate.major == base.major
    } else {
        candidate.major == base.major && candidate.minor == base.minor
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{Version, VersionOp, VersionReq};

    #[test]
    fn version_parsing_and_display() {
        assert_eq!(Version::parse("1"), Ok(Version::new(1, 0, 0)));
        assert_eq!(Version::parse("1.2"), Ok(Version::new(1, 2, 0)));
        assert_eq!(Version::parse("1.2.3"), Ok(Version::new(1, 2, 3)));
        assert_eq!(Version::new(1, 2, 3).to_string(), "1.2.3");
        assert!(Version::parse("").is_err());
        assert!(Version::parse("1.2.3.4").is_err());
        assert!(Version::parse("01.2.3").is_err());
        assert!(Version::parse("1.x.3").is_err());
        assert!(Version::parse("1.2.3-alpha").is_err());
        assert!(Version::parse("1.2.3+build").is_err());
    }

    #[test]
    fn operators_parse_and_match() {
        let caret = VersionReq::parse("^1.2.3").expect("caret");
        assert_eq!(caret.op, VersionOp::Caret);
        assert!(caret.matches(&Version::new(1, 2, 3)));
        assert!(caret.matches(&Version::new(1, 9, 9)));
        assert!(!caret.matches(&Version::new(1, 2, 2)));
        assert!(!caret.matches(&Version::new(2, 0, 0)));

        let tilde = VersionReq::parse("~1.2").expect("tilde");
        assert!(tilde.matches(&Version::new(1, 2, 9)));
        assert!(!tilde.matches(&Version::new(1, 3, 0)));

        assert!(
            VersionReq::parse(">=1.0.0")
                .expect("ge")
                .matches(&Version::new(1, 0, 0))
        );
        assert!(
            !VersionReq::parse(">1.0.0")
                .expect("gt")
                .matches(&Version::new(1, 0, 0))
        );
        assert!(
            VersionReq::parse("<=2.1")
                .expect("le")
                .matches(&Version::new(2, 1, 0))
        );
        assert!(
            VersionReq::parse("<2.1")
                .expect("lt")
                .matches(&Version::new(2, 0, 9))
        );
        assert!(
            VersionReq::parse("=1.2.3")
                .expect("eq")
                .matches(&Version::new(1, 2, 3))
        );
        assert!(
            !VersionReq::parse("=1.2")
                .expect("eq")
                .matches(&Version::new(1, 2, 1))
        );
    }

    #[test]
    fn caret_zero_rules() {
        let req = VersionReq::parse("^0.2.3").expect("caret");
        assert!(req.matches(&Version::new(0, 2, 3)));
        assert!(req.matches(&Version::new(0, 2, 9)));
        assert!(!req.matches(&Version::new(0, 3, 0)));

        let req = VersionReq::parse("^0.0.3").expect("caret");
        assert!(req.matches(&Version::new(0, 0, 3)));
        assert!(!req.matches(&Version::new(0, 0, 4)));

        let req = VersionReq::parse("^0.0").expect("caret");
        assert!(req.matches(&Version::new(0, 0, 9)));
        assert!(!req.matches(&Version::new(0, 1, 0)));

        let req = VersionReq::parse("^0").expect("caret");
        assert!(req.matches(&Version::new(0, 9, 9)));
        assert!(!req.matches(&Version::new(1, 0, 0)));
    }

    #[test]
    fn bare_version_uses_caret_and_rejects_bad_requirements() {
        let req = VersionReq::parse("1.0.0").expect("bare");
        assert_eq!(req.op, VersionOp::Caret);
        assert!(req.matches(&Version::new(1, 9, 9)));
        assert!(!req.matches(&Version::new(2, 0, 0)));
        assert!(VersionReq::parse("").is_err());
        assert!(VersionReq::parse(">=").is_err());
        assert!(VersionReq::parse("=>1.0").is_err());
        assert!(VersionReq::parse("^1.0.0-rc1").is_err());
    }
}
