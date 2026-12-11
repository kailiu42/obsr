use bstr::BString;

/// The provider identity targeted by a job conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Forbid every provider of the capability.
    Capability,
    /// Forbid providers whose package name matches the capability name.
    Package,
}

/// A capability or package the expansion must not install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobConflict {
    /// Capability or rich dependency being forbidden.
    pub dependency: BString,
    /// Whether virtual providers are included.
    pub kind: ConflictKind,
}

/// Per-job switches that can enable or override expansion policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpandFlags {
    /// Ignore conflicts and obsoletes in package metadata, not job or config conflicts.
    pub ignore_conflicts: bool,
    /// Treat unresolved file requirements as errors even in RPM repositories.
    pub keep_file_requires: bool,
    /// Install the recommendations of installed packages.
    pub recommends: bool,
    /// Install packages that supplement the installed set.
    pub supplements: bool,
    /// Suppress the project configuration's Ignore entries, not job ignores.
    pub ignore_config_ignores: bool,
}

/// Direct requests, deferred requirements, and policy for one expansion job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpandRequest {
    /// Requests that can select a same-named package rather than a virtual provider.
    pub direct: Vec<BString>,
    /// Requests with no implicit preference for a same-named package.
    pub deferred: Vec<BString>,
    /// An explicit boundary, even if no argument follows it yet. Wrappers may
    /// append recipe-specific dependencies after it.
    pub direct_boundary: bool,
    /// Capabilities or packages excluded from transitive dependency resolution.
    pub ignores: Vec<BString>,
    /// Conflicts specified by the job.
    pub conflicts: Vec<JobConflict>,
    /// Job-local expansion settings.
    pub flags: ExpandFlags,
    /// Return native multiarch requirements separately instead of installing them.
    pub extract_native: bool,
}

const DIRECT_END: &[u8] = b"--directdepsend--";
const EXTRACT_NATIVE: &[u8] = b"--extractnative--";

impl ExpandRequest {
    /// Interpret upstream list tokens. A leading extraction marker stands for the
    /// Perl marker/array-reference pair; extraction is returned in `ExpandResult`.
    #[must_use]
    pub fn from_upstream_args(args: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Self {
        let mut request = Self::default();
        let mut deferred = false;
        for (index, arg) in args.into_iter().enumerate() {
            let arg = arg.as_ref();
            match arg {
                DIRECT_END => {
                    deferred = true;
                    request.direct_boundary = true;
                }
                EXTRACT_NATIVE if index == 0 => request.extract_native = true,
                b"--ignoreconflicts--" => request.flags.ignore_conflicts = true,
                b"--keepfilerequires--" => request.flags.keep_file_requires = true,
                b"--dorecommends--" => request.flags.recommends = true,
                b"--dosupplements--" => request.flags.supplements = true,
                b"--ignoreignore--" => request.flags.ignore_config_ignores = true,
                [b'-', name @ ..] => request.ignores.push(name.into()),
                _ if deferred => request.deferred.push(arg.into()),
                [b'!', b'!', dep @ ..] => request.conflicts.push(JobConflict {
                    dependency: dep.into(),
                    kind: ConflictKind::Package,
                }),
                [b'!', dep @ ..] => request.conflicts.push(JobConflict {
                    dependency: dep.into(),
                    kind: ConflictKind::Capability,
                }),
                _ => request.direct.push(arg.into()),
            }
        }
        request
    }

    /// Interpret upstream list tokens.
    #[must_use]
    pub fn from_args(args: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Self {
        Self::from_upstream_args(args)
    }

    /// Produce a canonical upstream argument list. An adapter asking Perl for native
    /// extraction must place its output array reference after the leading marker.
    #[must_use]
    pub fn to_upstream_args(&self) -> Vec<BString> {
        let mut args = Vec::new();
        if self.extract_native {
            args.push(EXTRACT_NATIVE.into());
        }
        args.extend(self.direct.iter().cloned());
        args.extend(self.conflicts.iter().map(|conflict| {
            let prefix: &[u8] = match conflict.kind {
                ConflictKind::Capability => b"!",
                ConflictKind::Package => b"!!",
            };
            concat(&[prefix, &conflict.dependency])
        }));
        args.extend(self.ignores.iter().map(|name| concat(&[b"-", name])));
        for (enabled, token) in [
            (
                self.flags.ignore_conflicts,
                b"--ignoreconflicts--".as_slice(),
            ),
            (self.flags.keep_file_requires, b"--keepfilerequires--"),
            (self.flags.recommends, b"--dorecommends--"),
            (self.flags.supplements, b"--dosupplements--"),
            (self.flags.ignore_config_ignores, b"--ignoreignore--"),
        ] {
            if enabled {
                args.push(token.into());
            }
        }
        if self.direct_boundary || !self.deferred.is_empty() {
            args.push(DIRECT_END.into());
            args.extend(self.deferred.iter().cloned());
        }
        args
    }
}

pub(super) fn concat(parts: &[&[u8]]) -> BString {
    parts.concat().into()
}
