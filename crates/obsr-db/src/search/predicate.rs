//! Compiles finite search predicates against the viewer-scoped search relations.

use obsr_model::search::{
    Association, Comparison, Field, Predicate, PredicateShapeError, Resource,
};
use sea_query::extension::postgres::PgExpr;
use sea_query::{Expr, ExprTrait, JoinType, Query, SelectStatement};
use thiserror::Error;

/// A predicate outside the finite query language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidPredicate {
    /// The predicate violates a structural limit.
    #[error(transparent)]
    Shape(#[from] PredicateShapeError),
    /// The field is unavailable at this location within the resource.
    #[error("unsupported search field {field:?} for {resource:?}")]
    Field {
        /// Resource being searched.
        resource: Resource,
        /// Field that could not be matched.
        field: Field,
    },
    /// The relationship is unavailable at this location within the resource.
    #[error("unsupported search association {association:?} for {resource:?}")]
    Association {
        /// Resource being searched.
        resource: Resource,
        /// Relationship that could not be traversed.
        association: Association,
    },
}

pub(super) fn compile(resource: Resource, predicate: &Predicate) -> Result<Expr, InvalidPredicate> {
    predicate.validate()?;
    compile_at(resource, Scope::Root(resource), predicate)
}

fn compile_at(
    resource: Resource,
    scope: Scope,
    predicate: &Predicate,
) -> Result<Expr, InvalidPredicate> {
    let field_expr = |field| {
        scope
            .field(field)
            .ok_or(InvalidPredicate::Field { resource, field })
    };
    let related = |association, predicate: &Predicate| -> Result<_, InvalidPredicate> {
        let (mut query, scope) =
            scope
                .association(association)
                .ok_or(InvalidPredicate::Association {
                    resource,
                    association,
                })?;
        query.and_where(compile_at(resource, scope, predicate)?);
        Ok(query)
    };
    match predicate {
        Predicate::All => Ok(Expr::cust("TRUE")),
        Predicate::Compare {
            field,
            comparison,
            value,
        } => Ok(compare(field_expr(*field)?, *comparison, value)),
        Predicate::Exists(field) => Ok(field_expr(*field)?.is_not_null()),
        Predicate::And(children) | Predicate::Or(children) => {
            let and = matches!(predicate, Predicate::And(_));
            let mut children = children.iter();
            let first = children.next().ok_or(PredicateShapeError::EmptyGroup)?;
            children.try_fold(compile_at(resource, scope, first)?, |left, child| {
                let right = compile_at(resource, scope, child)?;
                Ok(if and { left.and(right) } else { left.or(right) })
            })
        }
        Predicate::Not(child) => match child.as_ref() {
            Predicate::Related {
                association,
                predicate,
            } => Ok(Expr::not_exists(related(*association, predicate)?)),
            // A missing field does not match, so its negated comparison does.
            _ => Ok(Expr::cust_with_expr(
                "($1) IS NOT TRUE",
                compile_at(resource, scope, child)?,
            )),
        },
        Predicate::Related {
            association,
            predicate,
        } => Ok(Expr::exists(related(*association, predicate)?)),
    }
}

fn compare(field: Expr, comparison: Comparison, value: &str) -> Expr {
    match comparison {
        Comparison::Eq => field.eq(value),
        Comparison::Ne => field.ne(value),
        Comparison::Lt => field.lt(value),
        Comparison::Le => field.lte(value),
        Comparison::Gt => field.gt(value),
        Comparison::Ge => field.gte(value),
        Comparison::Contains | Comparison::StartsWith | Comparison::EndsWith => {
            // PostgreSQL's default LIKE escape is backslash. Only the wildcards
            // describing the selected function may have special meaning.
            let mut pattern = String::with_capacity(value.len() + 2);
            if comparison != Comparison::StartsWith {
                pattern.push('%');
            }
            for ch in value.chars() {
                if matches!(ch, '%' | '_' | '\\') {
                    pattern.push('\\');
                }
                pattern.push(ch);
            }
            if comparison != Comparison::EndsWith {
                pattern.push('%');
            }
            field.ilike(pattern)
        }
    }
}

#[derive(Clone, Copy)]
enum Scope {
    Root(Resource),
    ProjectPackage,
    ProjectRepository,
    ProjectDevel,
    PackageDevel,
    RepositoryPath,
    PersonRole,
    GroupRole,
    AttributeInstance,
    PackageIssue,
    ChannelEntry,
    PublishedPath,
    ReleaseRepository,
    ReleasePackage,
}

impl Scope {
    fn field(self, field: Field) -> Option<Expr> {
        use Field::*;
        use Scope::*;

        let column = match (self, field) {
            (Root(Resource::Project), Name) => ("p", "name"),
            (Root(Resource::Project), Kind) => ("p", "kind"),
            (Root(Resource::Project), Title) => ("p", "title"),
            (Root(Resource::Project), Description) => ("p", "description"),
            (Root(Resource::Project), Url) => ("p", "url"),
            (Root(Resource::Package), Name) => ("k", "name"),
            (Root(Resource::Package), Title) => ("k", "title"),
            (Root(Resource::Package), Description) => ("k", "description"),
            (Root(Resource::Repository), Name) => ("r", "name"),
            (Root(Resource::Person), Login) => ("u", "login"),
            (Root(Resource::Person), RealName) => ("u", "realname"),
            (
                Root(
                    Resource::Package
                    | Resource::Repository
                    | Resource::Issue
                    | Resource::Channel
                    | Resource::ChannelBinary
                    | Resource::PublishedBinary
                    | Resource::PublishedPattern
                    | Resource::PublishedRepoInfo
                    | Resource::ReleasedBinary,
                ),
                Project,
            ) => ("p", "name"),
            (
                Root(
                    Resource::Issue
                    | Resource::Channel
                    | Resource::PublishedBinary
                    | Resource::ReleasedBinary,
                ),
                Package,
            ) => ("k", "name"),
            (
                Root(
                    Resource::PublishedBinary
                    | Resource::PublishedPattern
                    | Resource::PublishedRepoInfo
                    | Resource::ReleasedBinary,
                ),
                Repository,
            ) => ("r", "name"),
            (
                Root(
                    Resource::Issue
                    | Resource::Channel
                    | Resource::ChannelBinary
                    | Resource::PublishedBinary
                    | Resource::PublishedPattern
                    | Resource::PublishedRepoInfo
                    | Resource::ReleasedBinary,
                ),
                Name,
            ) => ("e", "name"),
            (Root(Resource::Issue), Tracker) => ("e", "tracker"),
            (
                Root(
                    Resource::ChannelBinary | Resource::PublishedBinary | Resource::ReleasedBinary,
                ),
                Arch,
            ) => ("e", "arch"),
            (
                Root(
                    Resource::PublishedBinary
                    | Resource::PublishedPattern
                    | Resource::PublishedRepoInfo,
                ),
                Filename,
            ) => ("e", "filename"),
            (Root(Resource::PublishedBinary), Version) => ("e", "version"),
            (Root(Resource::PublishedBinary), Versrel) => ("e", "versrel"),
            (Root(Resource::PublishedBinary), BaseProject) => ("path_p", "name"),
            (Root(Resource::ChannelBinary), Package) | (ChannelEntry, Package) => {
                ("dest_k", "name")
            }
            (ProjectPackage, Name) => ("child_k", "name"),
            (ProjectRepository, Name) => ("child_r", "name"),
            (ProjectDevel | PackageDevel, Project) => ("devel_p", "name"),
            (PackageDevel, Package) => ("devel_k", "name"),
            (RepositoryPath, Project) => ("target_p", "name"),
            (RepositoryPath, Repository) => ("target_r", "name"),
            (PersonRole | GroupRole, Role) => ("ra", "role"),
            (PersonRole, UserId) => ("principal", "login"),
            (GroupRole, GroupId) => {
                // The identity table's nondeterministic ICU collation cannot
                // be used with ILIKE on PG 17.
                return Some(Expr::cust_with_expr(
                    "$1 COLLATE \"default\"",
                    col(("principal", "title")),
                ));
            }
            (AttributeInstance, Name) => {
                return Some(
                    col(("an", "name"))
                        .concat(Expr::cust("':'"))
                        .concat(col(("at", "name"))),
                );
            }
            (PackageIssue, Name) => ("i", "name"),
            (PackageIssue, Tracker) => ("i", "tracker"),
            (ChannelEntry, Name) => ("b", "name"),
            (ChannelEntry, Arch) => ("b", "arch"),
            (PublishedPath, Project) => ("path_p", "name"),
            (PublishedPath, Repository) => ("path_r", "name"),
            (ReleaseRepository, Project) => ("p", "name"),
            (ReleaseRepository, Name) => ("r", "name"),
            (ReleasePackage, Package) => ("k", "name"),
            _ => return None,
        };
        Some(col(column))
    }

    fn association(self, association: Association) -> Option<(SelectStatement, Self)> {
        use Scope::*;

        let mut query = Query::select();
        query.expr(Expr::cust("1"));
        let child = match (self, association) {
            (Root(Resource::Project), Association::Package) => {
                query
                    .from_as("visible_packages", "child_k")
                    .and_where(col(("child_k", "project_id")).equals(("p", "id")));
                ProjectPackage
            }
            (Root(Resource::Project), Association::Repository) => {
                query
                    .from_as("visible_repositories", "child_r")
                    .and_where(col(("child_r", "project_id")).equals(("p", "id")));
                ProjectRepository
            }
            (Root(Resource::Project), Association::Devel) => {
                query
                    .from_as("visible_projects", "devel_p")
                    .and_where(col(("devel_p", "id")).equals(("p", "devel_project_id")));
                ProjectDevel
            }
            (Root(Resource::Package), Association::Devel) => {
                query
                    .from_as("visible_packages", "devel_k")
                    .join_as(
                        JoinType::InnerJoin,
                        "visible_projects",
                        "devel_p",
                        col(("devel_p", "id")).equals(("devel_k", "project_id")),
                    )
                    .and_where(col(("devel_k", "id")).equals(("k", "devel_package_id")))
                    .and_where(col(("devel_k", "readable")));
                PackageDevel
            }
            (Root(Resource::Repository) | ProjectRepository, Association::Path) => {
                let repository = if matches!(self, ProjectRepository) {
                    "child_r"
                } else {
                    "r"
                };
                query
                    .from_as("repository_paths", "rp")
                    .join_as(
                        JoinType::InnerJoin,
                        "visible_repositories",
                        "target_r",
                        col(("target_r", "id")).equals(("rp", "target_repository_id")),
                    )
                    .join_as(
                        JoinType::InnerJoin,
                        "visible_projects",
                        "target_p",
                        col(("target_p", "id")).equals(("target_r", "project_id")),
                    )
                    .and_where(col(("rp", "repository_id")).equals((repository, "id")))
                    .and_where(col(("rp", "kind")).eq("path"));
                RepositoryPath
            }
            (
                Root(Resource::Project | Resource::Package),
                Association::Person | Association::Group,
            ) => {
                query
                    .from_as("role_assignments", "ra")
                    .and_where(col(("ra", "project_id")).equals(("p", "id")))
                    .and_where(if matches!(self, Root(Resource::Package)) {
                        col(("ra", "package_id")).equals(("k", "id"))
                    } else {
                        col(("ra", "package_id")).is_null()
                    });
                let (table, key, scope) = if association == Association::Person {
                    ("users", "user_id", PersonRole)
                } else {
                    ("groups", "group_id", GroupRole)
                };
                query.join_as(
                    JoinType::InnerJoin,
                    table,
                    "principal",
                    col(("principal", "id")).equals(("ra", key)),
                );
                scope
            }
            (Root(Resource::Project | Resource::Package), Association::Attribute)
            | (Root(Resource::Package), Association::ProjectAttribute) => {
                query
                    .from_as("attribute_instances", "ai")
                    .join_as(
                        JoinType::InnerJoin,
                        "attribute_types",
                        "at",
                        col(("at", "id")).equals(("ai", "type_id")),
                    )
                    .join_as(
                        JoinType::InnerJoin,
                        "attribute_namespaces",
                        "an",
                        col(("an", "id")).equals(("at", "namespace_id")),
                    )
                    .and_where(col(("ai", "project_id")).equals(("p", "id")))
                    .and_where(col(("ai", "binary")).is_null())
                    .and_where(
                        if matches!(self, Root(Resource::Package))
                            && association == Association::Attribute
                        {
                            col(("ai", "package_id")).equals(("k", "id"))
                        } else {
                            col(("ai", "package_id")).is_null()
                        },
                    );
                AttributeInstance
            }
            (Root(Resource::Package), Association::Issue) => {
                query
                    .from_as("current_source_search_issues", "i")
                    .and_where(col(("k", "readable")))
                    .and_where(col(("i", "package_id")).equals(("k", "id")));
                PackageIssue
            }
            (Root(Resource::Channel), Association::Binary) => {
                query
                    .from_as("source_search_channel_binaries", "b")
                    .join_as(
                        JoinType::LeftJoin,
                        "visible_packages",
                        "dest_k",
                        col(("dest_k", "id"))
                            .equals(("b", "destination_package_id"))
                            .and(col(("dest_k", "readable"))),
                    )
                    .join_as(
                        JoinType::LeftJoin,
                        "visible_repositories",
                        "dest_r",
                        col(("dest_r", "id")).equals(("b", "destination_repository_id")),
                    )
                    .and_where(col(("b", "package_id")).equals(("e", "package_id")))
                    .and_where(col(("b", "revision_id")).equals(("e", "revision_id")))
                    .and_where(col(("b", "channel_name")).equals(("e", "name")))
                    .and_where(
                        col(("b", "destination_package_id"))
                            .is_null()
                            .or(col(("dest_k", "id")).is_not_null()),
                    )
                    .and_where(
                        col(("b", "destination_repository_id"))
                            .is_null()
                            .or(col(("dest_r", "id")).is_not_null()),
                    );
                ChannelEntry
            }
            // The root statement has already scoped these one-to-one links
            // through the visible project, repository and package relations.
            (Root(Resource::PublishedBinary), Association::Path) => {
                query.and_where(col(("path_p", "id")).is_not_null());
                PublishedPath
            }
            (Root(Resource::ReleasedBinary), Association::Repository) => ReleaseRepository,
            (Root(Resource::ReleasedBinary), Association::Publish) => ReleasePackage,
            _ => return None,
        };
        Some((query, child))
    }
}

fn col(column: (&'static str, &'static str)) -> Expr {
    Expr::col(column)
}

#[cfg(test)]
mod tests {
    use obsr_model::search::{Association, Comparison, Field, Predicate, Resource};
    use sea_query::{Expr, Query};
    use sea_query::{PostgresQueryBuilder, Values};

    use super::{InvalidPredicate, compile};

    fn build(resource: Resource, predicate: &Predicate) -> (String, Values) {
        let expr = compile(resource, predicate).expect("test predicate should be supported");
        Query::select()
            .expr(Expr::cust("1"))
            .and_where(expr)
            .build(PostgresQueryBuilder)
    }

    fn comparison(field: Field, comparison: Comparison, value: &str) -> Predicate {
        Predicate::Compare {
            field,
            comparison,
            value: value.into(),
        }
    }

    #[test]
    fn string_functions_bind_literal_wildcards_and_backslashes() {
        for (operator, pattern) in [
            (Comparison::Contains, r"%\%\_\\'%"),
            (Comparison::StartsWith, r"\%\_\\'%"),
            (Comparison::EndsWith, r"%\%\_\\'"),
        ] {
            let (sql, values) = build(
                Resource::Package,
                &comparison(Field::Name, operator, r"%_\'"),
            );
            assert!(sql.ends_with(r#""k"."name" ILIKE $1"#), "{sql}");
            assert_eq!(values.0, vec![pattern.into()]);
        }
        let (sql, values) = build(
            Resource::Package,
            &comparison(Field::Name, Comparison::Eq, r"%_\'"),
        );
        assert!(sql.ends_with(r#""k"."name" = $1"#), "{sql}");
        assert_eq!(values.0, vec![r"%_\'".into()]);
    }

    #[test]
    fn a_role_group_uses_one_correlated_assignment_with_both_binds() {
        let (sql, values) = build(
            Resource::Package,
            &Predicate::Related {
                association: Association::Person,
                predicate: Box::new(Predicate::And(vec![
                    comparison(Field::UserId, Comparison::Eq, "bob"),
                    comparison(Field::Role, Comparison::Eq, "bugowner"),
                ])),
            },
        );
        assert_eq!(sql.matches("EXISTS").count(), 1, "{sql}");
        for expr in [
            r#""principal"."id" = "ra"."user_id""#,
            r#""ra"."package_id" = "k"."id""#,
            r#""principal"."login" = $1"#,
            r#""ra"."role" = $2"#,
        ] {
            assert!(sql.contains(expr), "{sql}");
        }
        assert_eq!(values.0, vec!["bob".into(), "bugowner".into()]);
    }

    #[test]
    fn attribute_scopes_use_explicit_instances_on_the_requested_container() {
        for (association, package_constraint) in [
            (Association::Attribute, r#""ai"."package_id" = "k"."id""#),
            (
                Association::ProjectAttribute,
                r#""ai"."package_id" IS NULL"#,
            ),
        ] {
            let (sql, values) = build(
                Resource::Package,
                &Predicate::Related {
                    association,
                    predicate: Box::new(comparison(Field::Name, Comparison::Eq, "OBS:Example")),
                },
            );
            for expr in [
                r#""ai"."project_id" = "p"."id""#,
                r#""ai"."binary" IS NULL"#,
                package_constraint,
            ] {
                assert!(sql.contains(expr), "{sql}");
            }
            assert_eq!(values.0, vec!["OBS:Example".into()]);
        }
    }

    #[test]
    fn negation_checks_the_absence_of_a_visible_path() {
        let (sql, _) = build(
            Resource::Project,
            &Predicate::Not(Box::new(Predicate::Related {
                association: Association::Repository,
                predicate: Box::new(Predicate::Related {
                    association: Association::Path,
                    predicate: Box::new(Predicate::Exists(Field::Project)),
                }),
            })),
        );
        assert!(
            sql.contains(r#"NOT EXISTS(SELECT 1 FROM "visible_repositories""#),
            "{sql}"
        );
        assert!(
            sql.contains(r#"JOIN "visible_repositories" AS "target_r""#),
            "{sql}"
        );
        assert!(
            sql.contains(r#"JOIN "visible_projects" AS "target_p""#),
            "{sql}"
        );
        assert!(
            sql.contains(r#""rp"."repository_id" = "child_r"."id""#),
            "{sql}"
        );
    }

    #[test]
    fn nullable_fields_are_negated_as_xpath_truth_values() {
        let (sql, _) = build(
            Resource::Person,
            &Predicate::Not(Box::new(comparison(Field::RealName, Comparison::Eq, "Bob"))),
        );
        assert!(
            sql.ends_with(r#"("u"."realname" = $1) IS NOT TRUE"#),
            "{sql}"
        );
    }

    #[test]
    fn unsupported_fields_are_not_ignored_even_behind_a_wildcard() {
        let predicate = Predicate::Or(vec![Predicate::All, Predicate::Exists(Field::Version)]);
        assert_eq!(
            compile(Resource::Project, &predicate),
            Err(InvalidPredicate::Field {
                resource: Resource::Project,
                field: Field::Version,
            })
        );
        let predicate = Predicate::Related {
            association: Association::Attribute,
            predicate: Box::new(Predicate::All),
        };
        assert_eq!(
            compile(Resource::Repository, &predicate),
            Err(InvalidPredicate::Association {
                resource: Resource::Repository,
                association: Association::Attribute,
            })
        );
    }
}
