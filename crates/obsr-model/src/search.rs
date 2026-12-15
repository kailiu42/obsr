//! Finite predicates and pagination for OBS search.

use thiserror::Error;

/// Maximum nesting of a search predicate, counting the root as level one.
pub const MAX_PREDICATE_DEPTH: usize = 16;

/// Maximum number of predicate nodes, including logic and association nodes.
pub const MAX_PREDICATE_NODES: usize = 256;

/// Collection selected by a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Source projects.
    Project,
    /// Source packages.
    Package,
    /// Build repositories.
    Repository,
    /// Users.
    Person,
    /// Issues referenced by the current source revisions.
    Issue,
    /// Channels declared by the current source revisions.
    Channel,
    /// Binary entries in current channels.
    ChannelBinary,
    /// Binaries in current publication snapshots.
    PublishedBinary,
    /// Patterns in current publication snapshots.
    PublishedPattern,
    /// Repositories with current publication metadata.
    PublishedRepoInfo,
    /// Target files from committed releases.
    ReleasedBinary,
}

/// A field within a resource or a related record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// Object name; for an attribute, the qualified `namespace:name`.
    Name,
    /// Project name.
    Project,
    /// Package name.
    Package,
    /// Repository name.
    Repository,
    /// Title.
    Title,
    /// Description.
    Description,
    /// Project kind.
    Kind,
    /// Project URL.
    Url,
    /// Person login.
    Login,
    /// Person's public display name.
    RealName,
    /// Login of a person in a role assignment.
    UserId,
    /// Title of a group in a role assignment.
    GroupId,
    /// Role in an assignment.
    Role,
    /// Issue tracker name.
    Tracker,
    /// Binary architecture (including `binaryarch` on channels).
    Arch,
    /// Published file name.
    Filename,
    /// Published binary version.
    Version,
    /// Combined published binary version and release.
    Versrel,
    /// Base project recorded for a published binary.
    BaseProject,
}

/// A comparison with a literal, never with another field or a SQL expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Comparison {
    /// Equal.
    Eq,
    /// Unequal.
    Ne,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
    /// Contains a case-insensitive literal substring.
    Contains,
    /// Starts with a case-insensitive literal prefix.
    StartsWith,
    /// Ends with a case-insensitive literal suffix.
    EndsWith,
}

/// A supported transition from a resource or related record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Association {
    /// A devel project or package.
    Devel,
    /// A repository belonging to a project, or the target of a release.
    Repository,
    /// An entry in a repository path.
    Path,
    /// A package belonging to a project.
    Package,
    /// A user's direct role assignment.
    Person,
    /// A group's direct role assignment.
    Group,
    /// An attribute instance at the current object's exact scope.
    Attribute,
    /// An attribute instance on a package's project.
    ProjectAttribute,
    /// An issue reference on the current package revision.
    Issue,
    /// A binary entry in the current channel.
    Binary,
    /// The target package of a release.
    Publish,
}

/// A parsed search predicate. Field and association support depends on the resource.
///
/// Parentheses and the outer XPath brackets affect grouping but do not produce nodes.
/// `boolean()` is represented by the predicate it wraps, such as an existence check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    /// `*`: match all visible records at this scope.
    All,
    /// Match a field against a literal.
    Compare {
        /// Field at the current scope.
        field: Field,
        /// Operation to apply.
        comparison: Comparison,
        /// Literal text.
        value: String,
    },
    /// The field is present.
    Exists(Field),
    /// All child predicates match; must contain at least one child.
    And(Vec<Predicate>),
    /// At least one child predicate matches; must contain at least one child.
    Or(Vec<Predicate>),
    /// The child predicate does not match.
    Not(Box<Predicate>),
    /// At least one visible related record satisfies the entire child predicate.
    ///
    /// Put a login and a role in one `Related` node to require the same assignment
    /// to satisfy both. `Not(Related { .. })` tests absence, including when all
    /// related records are invisible.
    Related {
        /// Relationship to traverse.
        association: Association,
        /// Predicate evaluated on one related record.
        predicate: Box<Predicate>,
    },
}

impl Predicate {
    /// Validates predicate shape independently of the resource whitelist.
    ///
    /// # Errors
    ///
    /// Rejects excessive nesting or node count, empty boolean groups, and literals
    /// containing NUL. The parser must separately bound its raw XPath input.
    pub fn validate(&self) -> Result<(), PredicateShapeError> {
        let mut remaining = MAX_PREDICATE_NODES;
        self.validate_at(1, &mut remaining)
    }

    fn validate_at(&self, depth: usize, remaining: &mut usize) -> Result<(), PredicateShapeError> {
        if depth > MAX_PREDICATE_DEPTH {
            return Err(PredicateShapeError::Depth);
        }
        *remaining = remaining.checked_sub(1).ok_or(PredicateShapeError::Nodes)?;
        match self {
            Self::Compare { value, .. } if value.as_bytes().contains(&0) => {
                return Err(PredicateShapeError::Nul);
            }
            Self::And(children) | Self::Or(children) => {
                if children.is_empty() {
                    return Err(PredicateShapeError::EmptyGroup);
                }
                for child in children {
                    child.validate_at(depth + 1, remaining)?;
                }
            }
            Self::Not(child)
            | Self::Related {
                predicate: child, ..
            } => {
                child.validate_at(depth + 1, remaining)?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Structural errors in a parsed search predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PredicateShapeError {
    /// The depth limit was exceeded.
    #[error("search predicate is nested too deeply")]
    Depth,
    /// The node limit was exceeded.
    #[error("search predicate has too many nodes")]
    Nodes,
    /// A conjunction or disjunction has no children.
    #[error("search predicate has an empty boolean group")]
    EmptyGroup,
    /// A literal contains a NUL character.
    #[error("search predicate literal contains NUL")]
    Nul,
}

/// Pagination after visibility, matching, and resource deduplication.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Page {
    /// Requested number of rows, or `None` for the resource's default.
    pub limit: Option<u32>,
    /// Number of matching rows to skip.
    pub offset: u64,
    /// For complete results, the configured cap on the total number of matches.
    /// `None` selects an ID page.
    pub full_limit: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_counts_associations_and_negation() {
        let mut predicate = Predicate::All;
        for _ in 1..MAX_PREDICATE_DEPTH {
            predicate = Predicate::Related {
                association: Association::Path,
                predicate: Box::new(predicate),
            };
        }
        assert_eq!(predicate.validate(), Ok(()));
        assert_eq!(
            Predicate::Not(Box::new(predicate)).validate(),
            Err(PredicateShapeError::Depth)
        );
    }

    #[test]
    fn node_budget_is_shared_across_branches() {
        let mut predicates = vec![
            Predicate::Or(vec![Predicate::All; 127]),
            Predicate::And(vec![Predicate::All; 125]),
            Predicate::All,
        ];
        assert_eq!(Predicate::And(predicates.clone()).validate(), Ok(()));
        predicates.push(Predicate::All);
        assert_eq!(
            Predicate::And(predicates).validate(),
            Err(PredicateShapeError::Nodes)
        );
    }

    #[test]
    fn empty_group_and_nul_literal_are_rejected_even_behind_all() {
        assert_eq!(
            Predicate::Or(vec![Predicate::All, Predicate::And(vec![])]).validate(),
            Err(PredicateShapeError::EmptyGroup)
        );
        assert_eq!(
            Predicate::Or(vec![
                Predicate::All,
                Predicate::Compare {
                    field: Field::Name,
                    comparison: Comparison::Eq,
                    value: "probe\0suffix".into(),
                },
            ])
            .validate(),
            Err(PredicateShapeError::Nul)
        );
    }
}
