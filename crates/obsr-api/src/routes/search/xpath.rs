//! Parses the finite OBS XPath predicate subset without evaluating it.

use obsr_model::search::{
    Association, Comparison, Field, MAX_PREDICATE_DEPTH, MAX_PREDICATE_NODES, Predicate, Resource,
};

use super::params::MAX_MATCH_BYTES;

/// An invalid, unsupported, or oversized XPath predicate.
#[derive(Debug)]
pub(super) struct InvalidXPath;

/// Parse a decoded `match` parameter using the resource's field and path whitelist.
pub(super) fn parse(resource: Resource, text: &str) -> Result<Predicate, InvalidXPath> {
    if text.len() > MAX_MATCH_BYTES {
        return Err(InvalidXPath);
    }

    let text = text.trim_ascii_start();
    let (rest, outer_depth) = if let Some(rest) = text.strip_prefix('[') {
        (rest, 1)
    } else if let Some(rest) = text
        .strip_prefix('(')
        .and_then(|rest| rest.trim_ascii_start().strip_prefix('['))
    {
        (rest, 2)
    } else {
        (text, 0)
    };
    let mut parser = Parser {
        rest,
        remaining_leaves: MAX_PREDICATE_NODES,
    };
    let term = parser.expression(Scope::Root(resource), outer_depth)?;
    if outer_depth > 0 {
        parser.expect("]")?;
        if outer_depth == 2 {
            parser.expect(")")?;
        }
    }
    if !parser.rest.trim_ascii().is_empty() {
        return Err(InvalidXPath);
    }

    let predicate = term.finish();
    predicate.validate().map_err(|_| InvalidXPath)?;
    Ok(predicate)
}

struct Parser<'a> {
    rest: &'a str,
    remaining_leaves: usize,
}

impl<'a> Parser<'a> {
    fn expression(&mut self, scope: Scope, depth: usize) -> Result<Term, InvalidXPath> {
        let first = self.conjunction(scope, depth)?;
        if !self.keyword("or") {
            return Ok(first);
        }
        let mut children = vec![first.finish(), self.conjunction(scope, depth)?.finish()];
        while self.keyword("or") {
            children.push(self.conjunction(scope, depth)?.finish());
        }
        Ok(Term::Plain(Predicate::Or(children)))
    }

    fn conjunction(&mut self, scope: Scope, depth: usize) -> Result<Term, InvalidXPath> {
        let first = self.atom(scope, depth)?;
        if !self.keyword("and") {
            return Ok(first);
        }
        let mut children = vec![first, self.atom(scope, depth)?];
        while self.keyword("and") {
            children.push(self.atom(scope, depth)?);
        }
        Ok(Term::And(children))
    }

    fn atom(&mut self, scope: Scope, depth: usize) -> Result<Term, InvalidXPath> {
        if self.take("*") {
            self.leaf()?;
            return Ok(Term::Plain(Predicate::All));
        }
        if self.take("(") {
            let child = self.expression(scope, nested_depth(depth)?)?;
            self.expect(")")?;
            return Ok(child);
        }
        let step = self.step()?;
        if let Step::Element(name) = step
            && self.take("(")
        {
            return self.function(scope, nested_depth(depth)?, name);
        }
        self.path(scope, depth, step, FieldTest::Suffix)
    }

    fn function(&mut self, scope: Scope, depth: usize, name: &str) -> Result<Term, InvalidXPath> {
        let term = match name {
            "not" => Term::Plain(Predicate::Not(Box::new(
                self.expression(scope, depth)?.finish(),
            ))),
            "boolean" => self.expression(scope, depth)?,
            _ => {
                let comparison = match name {
                    "contains" => Comparison::Contains,
                    "starts-with" => Comparison::StartsWith,
                    "ends-with" => Comparison::EndsWith,
                    _ => return Err(InvalidXPath),
                };
                let step = self.step()?;
                self.path(scope, depth, step, FieldTest::Substring(comparison))?
            }
        };
        self.expect(")")?;
        Ok(term)
    }

    fn path(
        &mut self,
        scope: Scope,
        depth: usize,
        step: Step<'_>,
        test: FieldTest,
    ) -> Result<Term, InvalidXPath> {
        if let Some(field) = scope.field(step) {
            return self.field_predicate(field, test).map(Term::Plain);
        }
        let Step::Element(name) = step else {
            return Err(InvalidXPath);
        };
        let (association, target) =
            if matches!(scope, Scope::Root(Resource::Package)) && name == "project" {
                self.expect("/")?;
                if !matches!(self.step()?, Step::Element("attribute")) {
                    return Err(InvalidXPath);
                }
                (Association::ProjectAttribute, Scope::AttributeInstance)
            } else {
                scope.association(name).ok_or(InvalidXPath)?
            };
        if self.take("/") {
            let step = self.step()?;
            let child = self.path(target, depth, step, test)?.finish();
            return Ok(match association {
                Association::Person => Term::Assignment(Assignment::Person, child),
                Association::Group => Term::Assignment(Assignment::Group, child),
                _ => Term::Plain(related(association, child)),
            });
        }
        if !matches!(test, FieldTest::Suffix) {
            return Err(InvalidXPath);
        }
        let child = if self.take("[") {
            let child = self.expression(target, nested_depth(depth)?)?;
            self.expect("]")?;
            child.finish()
        } else {
            self.leaf()?;
            Predicate::All
        };
        Ok(Term::Plain(related(association, child)))
    }

    fn field_predicate(
        &mut self,
        field: Field,
        test: FieldTest,
    ) -> Result<Predicate, InvalidXPath> {
        self.leaf()?;
        let (comparison, value) = match test {
            FieldTest::Suffix => {
                let Some(comparison) = self.comparison() else {
                    return Ok(Predicate::Exists(field));
                };
                (comparison, self.literal()?)
            }
            FieldTest::Substring(comparison) => {
                self.expect(",")?;
                (comparison, self.quoted_literal()?)
            }
        };
        Ok(Predicate::Compare {
            field,
            comparison,
            value: value.to_owned(),
        })
    }

    fn leaf(&mut self) -> Result<(), InvalidXPath> {
        // Grouping flat role constraints changes the number of inner nodes,
        // but every leaf survives into the final, independently validated AST.
        self.remaining_leaves = self.remaining_leaves.checked_sub(1).ok_or(InvalidXPath)?;
        Ok(())
    }

    fn comparison(&mut self) -> Option<Comparison> {
        [
            ("=", Comparison::Eq),
            ("!=", Comparison::Ne),
            ("<=", Comparison::Le),
            (">=", Comparison::Ge),
            ("<", Comparison::Lt),
            (">", Comparison::Gt),
        ]
        .into_iter()
        .find_map(|(token, comparison)| self.take(token).then_some(comparison))
    }

    fn literal(&mut self) -> Result<&'a str, InvalidXPath> {
        self.rest = self.rest.trim_ascii_start();
        if self.rest.starts_with(['\'', '"']) {
            return self.quoted_literal();
        }
        // REXML's unsigned integer and decimal tokens can also be comparison
        // operands. Keep their spelling: the finite DB fields are textual.
        let whole = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        let len = if let Some(fraction) = self.rest[whole..].strip_prefix('.') {
            let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err(InvalidXPath);
            }
            whole + 1 + digits
        } else if whole != 0 {
            whole
        } else {
            return Err(InvalidXPath);
        };
        let (value, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(value)
    }

    fn quoted_literal(&mut self) -> Result<&'a str, InvalidXPath> {
        self.rest = self.rest.trim_ascii_start();
        let quote = match self.rest.as_bytes().first() {
            Some(b'\'') => '\'',
            Some(b'"') => '"',
            _ => return Err(InvalidXPath),
        };
        let (value, rest) = self.rest[1..].split_once(quote).ok_or(InvalidXPath)?;
        self.rest = rest;
        Ok(value)
    }

    fn step(&mut self) -> Result<Step<'a>, InvalidXPath> {
        let attribute = self.take("@");
        self.rest = self.rest.trim_ascii_start();
        let mut bytes = self.rest.bytes();
        if !matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')) {
            return Err(InvalidXPath);
        }
        let len = 1 + bytes.take_while(|&byte| is_name_byte(byte)).count();
        let (name, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(if attribute {
            Step::Attr(name)
        } else {
            Step::Element(name)
        })
    }

    fn take(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_ascii_start();
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<(), InvalidXPath> {
        self.take(token).then_some(()).ok_or(InvalidXPath)
    }

    fn keyword(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_ascii_start();
        if let Some(rest) = self.rest.strip_prefix(token)
            && !rest.bytes().next().is_some_and(is_name_byte)
        {
            self.rest = rest;
            true
        } else {
            false
        }
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn nested_depth(depth: usize) -> Result<usize, InvalidXPath> {
    (depth < MAX_PREDICATE_DEPTH)
        .then_some(depth + 1)
        .ok_or(InvalidXPath)
}

#[derive(Clone, Copy)]
enum FieldTest {
    Suffix,
    Substring(Comparison),
}

#[derive(Clone, Copy)]
enum Step<'a> {
    Attr(&'a str),
    Element(&'a str),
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

// Keep these transitions aligned with obsr-db's viewer-scoped search whitelist.
impl Scope {
    fn field(self, step: Step<'_>) -> Option<Field> {
        use Resource::*;
        use Scope::*;
        use Step::{Attr, Element};

        Some(match (self, step) {
            (
                Root(
                    Project | Package | Repository | Issue | Channel | ChannelBinary
                    | PublishedBinary | PublishedPattern | PublishedRepoInfo | ReleasedBinary,
                )
                | ProjectPackage
                | ProjectRepository
                | AttributeInstance
                | PackageIssue
                | ChannelEntry
                | ReleaseRepository,
                Attr("name"),
            ) => Field::Name,
            (Root(Project | Package), Element("title")) => Field::Title,
            (Root(Project | Package), Element("description")) => Field::Description,
            (Root(Project), Attr("kind")) => Field::Kind,
            (Root(Project), Element("url")) => Field::Url,
            (Root(Person), Attr("login")) => Field::Login,
            (Root(Person), Attr("realname")) => Field::RealName,
            (
                Root(
                    Package | Repository | Issue | Channel | ChannelBinary | PublishedBinary
                    | PublishedPattern | PublishedRepoInfo | ReleasedBinary,
                )
                | ProjectDevel
                | PackageDevel
                | RepositoryPath
                | PublishedPath
                | ReleaseRepository,
                Attr("project"),
            ) => Field::Project,
            (
                Root(Issue | Channel | ChannelBinary | PublishedBinary | ReleasedBinary)
                | PackageDevel
                | ChannelEntry
                | ReleasePackage,
                Attr("package"),
            ) => Field::Package,
            (
                Root(PublishedBinary | PublishedPattern | PublishedRepoInfo | ReleasedBinary)
                | RepositoryPath
                | PublishedPath,
                Attr("repository"),
            ) => Field::Repository,
            (Root(Issue) | PackageIssue, Attr("tracker")) => Field::Tracker,
            (Root(ChannelBinary) | ChannelEntry, Attr("binaryarch"))
            | (Root(PublishedBinary | ReleasedBinary), Attr("arch")) => Field::Arch,
            (Root(PublishedBinary | PublishedPattern | PublishedRepoInfo), Attr("filename")) => {
                Field::Filename
            }
            (Root(PublishedBinary), Attr("version")) => Field::Version,
            (Root(PublishedBinary), Attr("versrel")) => Field::Versrel,
            (Root(PublishedBinary), Attr("baseproject")) => Field::BaseProject,
            (PersonRole, Attr("userid")) => Field::UserId,
            (GroupRole, Attr("groupid")) => Field::GroupId,
            (PersonRole | GroupRole, Attr("role")) => Field::Role,
            _ => return None,
        })
    }

    fn association(self, name: &str) -> Option<(Association, Self)> {
        use Resource::*;
        use Scope::*;

        Some(match (self, name) {
            (Root(Project), "package") => (Association::Package, ProjectPackage),
            (Root(Project), "repository") => (Association::Repository, ProjectRepository),
            (Root(Project), "devel") => (Association::Devel, ProjectDevel),
            (Root(Package), "devel") => (Association::Devel, PackageDevel),
            (Root(Repository) | ProjectRepository, "path") => (Association::Path, RepositoryPath),
            (Root(Project | Package), "person") => (Association::Person, PersonRole),
            (Root(Project | Package), "group") => (Association::Group, GroupRole),
            (Root(Project | Package), "attribute") => (Association::Attribute, AttributeInstance),
            (Root(Package), "issue") => (Association::Issue, PackageIssue),
            (Root(Channel), "binary") => (Association::Binary, ChannelEntry),
            (Root(PublishedBinary), "path") => (Association::Path, PublishedPath),
            (Root(ReleasedBinary), "repository") => (Association::Repository, ReleaseRepository),
            (Root(ReleasedBinary), "publish") => (Association::Publish, ReleasePackage),
            _ => return None,
        })
    }
}

enum Assignment {
    Person,
    Group,
}

impl Assignment {
    fn association(self) -> Association {
        match self {
            Self::Person => Association::Person,
            Self::Group => Association::Group,
        }
    }
}

enum Term {
    Plain(Predicate),
    Assignment(Assignment, Predicate),
    And(Vec<Self>),
}

impl Term {
    fn finish(self) -> Predicate {
        match self {
            Self::Plain(predicate) => predicate,
            Self::Assignment(kind, predicate) => related(kind.association(), predicate),
            Self::And(terms) => {
                let mut conjuncts = Conjuncts::default();
                for term in terms {
                    conjuncts.push(term);
                }
                conjuncts.finish()
            }
        }
    }
}

#[derive(Default)]
struct Conjuncts {
    ordinary: Vec<Predicate>,
    person: Option<Predicate>,
    group: Option<Predicate>,
}

impl Conjuncts {
    fn push(&mut self, term: Term) {
        // Flat role predicates in the same conjunction share a row, even across
        // parentheses. OR, NOT, and explicit association scopes are already
        // sealed in Plain predicates, so their assignments cannot be combined.
        match term {
            Term::Plain(predicate) => self.ordinary.push(predicate),
            Term::And(terms) => {
                for term in terms {
                    self.push(term);
                }
            }
            Term::Assignment(kind, predicate) => {
                let slot = match kind {
                    Assignment::Person => &mut self.person,
                    Assignment::Group => &mut self.group,
                };
                *slot = Some(match slot.take() {
                    Some(Predicate::And(mut children)) => {
                        children.push(predicate);
                        Predicate::And(children)
                    }
                    Some(first) => Predicate::And(vec![first, predicate]),
                    None => predicate,
                });
            }
        }
    }

    fn finish(mut self) -> Predicate {
        if let Some(predicate) = self.person {
            if self.ordinary.is_empty() && self.group.is_none() {
                return related(Association::Person, predicate);
            }
            self.ordinary.push(related(Association::Person, predicate));
        }
        if let Some(predicate) = self.group {
            if self.ordinary.is_empty() {
                return related(Association::Group, predicate);
            }
            self.ordinary.push(related(Association::Group, predicate));
        }
        Predicate::And(self.ordinary)
    }
}

fn related(association: Association, predicate: Predicate) -> Predicate {
    Predicate::Related {
        association,
        predicate: Box::new(predicate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(field: Field, comparison: Comparison, value: &str) -> Predicate {
        Predicate::Compare {
            field,
            comparison,
            value: value.to_owned(),
        }
    }

    fn eq(field: Field, value: &str) -> Predicate {
        condition(field, Comparison::Eq, value)
    }

    #[test]
    fn distinguishes_or_and_and_honors_grouping() {
        let project = eq(Field::Project, "Factory");
        let name = eq(Field::Name, "widget");
        let title = Predicate::Exists(Field::Title);
        let excluded = Predicate::Not(Box::new(title));
        assert_eq!(
            parse(
                Resource::Package,
                r#"([ @project='Factory' or @name="widget" and not(boolean(title)) ])"#
            )
            .expect("osc-style wrapper and nested boolean functions should parse"),
            Predicate::Or(vec![
                project.clone(),
                Predicate::And(vec![name.clone(), excluded.clone()])
            ]),
        );
        assert_eq!(
            parse(
                Resource::Package,
                "(@project='Factory' or @name='widget') and not(title)"
            )
            .expect("parentheses should override conjunction precedence"),
            Predicate::And(vec![Predicate::Or(vec![project, name]), excluded]),
        );
        assert_eq!(
            parse(Resource::Project, "[*]").expect("wrapped wildcard should parse"),
            Predicate::All,
        );
    }

    #[test]
    fn compares_only_fields_against_literals() {
        for (operator, comparison) in [
            ("=", Comparison::Eq),
            ("!=", Comparison::Ne),
            ("<", Comparison::Lt),
            ("<=", Comparison::Le),
            (">", Comparison::Gt),
            (">=", Comparison::Ge),
        ] {
            let input = format!("@version{operator}2.01");
            assert_eq!(
                parse(Resource::PublishedBinary, &input).expect("numeric literal should parse"),
                condition(Field::Version, comparison, "2.01"),
                "{input:?}",
            );
        }
        for (input, value) in [
            ("@version=.7", ".7"),
            ("@version=12", "12"),
            (r#"@version="2.01-7""#, "2.01-7"),
        ] {
            assert_eq!(
                parse(Resource::PublishedBinary, input).expect("version literal should parse"),
                eq(Field::Version, value),
            );
        }
    }

    #[test]
    fn substring_functions_preserve_literal_wildcards_and_delimiters() {
        for (function, comparison) in [
            ("contains", Comparison::Contains),
            ("starts-with", Comparison::StartsWith),
            ("ends-with", Comparison::EndsWith),
        ] {
            let value = r"100%_x\[]()'and";
            let input = format!(r#"{function}(title,"{value}")"#);
            assert_eq!(
                parse(Resource::Package, &input).expect("punctuation inside literal should parse"),
                condition(Field::Title, comparison, value),
            );
        }
    }

    #[test]
    fn keeps_flat_role_constraints_on_the_same_assignment() {
        let person = related(
            Association::Person,
            Predicate::And(vec![
                eq(Field::UserId, "alice"),
                eq(Field::Role, "maintainer"),
            ]),
        );
        let group = related(
            Association::Group,
            Predicate::And(vec![
                eq(Field::GroupId, "team"),
                eq(Field::Role, "bugowner"),
            ]),
        );
        assert_eq!(
            parse(
                Resource::Package,
                "person[@userid='alice' and @role='maintainer']"
            )
            .expect("scoped person predicate should parse"),
            person,
        );
        assert_eq!(
            parse(
                Resource::Project,
                "(person/@userid='alice' and group/@groupid='team') and group/@role='bugowner' and person/@role='maintainer'",
            )
            .expect("osc flat role predicates should parse"),
            Predicate::And(vec![person, group]),
        );
    }

    #[test]
    fn does_not_merge_assignments_across_boolean_or_explicit_scopes() {
        let alice = related(Association::Person, eq(Field::UserId, "alice"));
        let role = related(Association::Person, eq(Field::Role, "maintainer"));
        let bob = related(Association::Person, eq(Field::UserId, "bob"));
        assert_eq!(
            parse(Resource::Project, "(person/@userid='alice' or not(person/@userid='bob')) and person/@role='maintainer'")
                .expect("role predicates under OR and NOT should parse"),
            Predicate::And(vec![
                Predicate::Or(vec![alice.clone(), Predicate::Not(Box::new(bob))]),
                role.clone(),
            ]),
        );
        assert_eq!(
            parse(
                Resource::Project,
                "person[@userid='alice'] and person/@role='maintainer'"
            )
            .expect("scoped and flat assignments should parse separately"),
            Predicate::And(vec![alice, role]),
        );
    }

    #[test]
    fn resolves_related_fields_using_the_exact_scope() {
        for (resource, input, want) in [
            (
                Resource::Package,
                "attribute/@name='OBS:OwnerRootProject'",
                related(
                    Association::Attribute,
                    eq(Field::Name, "OBS:OwnerRootProject"),
                ),
            ),
            (
                Resource::Package,
                "project/attribute/@name='OBS:OwnerRootProject'",
                related(
                    Association::ProjectAttribute,
                    eq(Field::Name, "OBS:OwnerRootProject"),
                ),
            ),
            (
                Resource::Project,
                "repository/path/@project='Base'",
                related(
                    Association::Repository,
                    related(Association::Path, eq(Field::Project, "Base")),
                ),
            ),
            (
                Resource::Repository,
                "path/@repository='standard'",
                related(Association::Path, eq(Field::Repository, "standard")),
            ),
            (
                Resource::Package,
                "devel/@package='src'",
                related(Association::Devel, eq(Field::Package, "src")),
            ),
            (
                Resource::PublishedBinary,
                "path/@project='Base'",
                related(Association::Path, eq(Field::Project, "Base")),
            ),
            (
                Resource::Package,
                "boolean(person/@role)",
                related(Association::Person, Predicate::Exists(Field::Role)),
            ),
        ] {
            assert_eq!(
                parse(resource, input).expect("whitelisted path should parse"),
                want,
                "{input:?}"
            );
        }
    }

    #[test]
    fn rejects_malformed_or_unsupported_xpath() {
        for input in [
            "",
            "[]",
            "([*]) and *",
            "([*]) [*]",
            "[(*]",
            "((*)",
            "@name='unterminated",
            "@name='a'='b'",
            "@name=@project",
            "@name='a'\0",
            "@name='a\0'",
            "@name=1.",
            "@name=1e6",
            "@name=-1",
            "@name=word",
            "@name==1",
            "and @name",
            "title or",
            "title andr title",
            "title|description",
            "contains(title)",
            "contains(title, 1)",
            "contains(title, @name)",
            "ends-with(title,'a','b')",
            "not()",
            "true()",
            "document('anything')",
            "//title",
            "../@name",
            "child::title",
            "person// @role",
            "@name/@project",
            "person[@role='maintainer']/@userid",
            "person[1]",
            "person/@groupid",
            "attribute/@value",
            "@login",
            "@title",
            "project/@name",
        ] {
            assert!(
                parse(Resource::Package, input).is_err(),
                "accepted {input:?}"
            );
        }
        for (resource, input) in [
            (Resource::Project, "devel/@package"),
            (Resource::Person, "@email"),
            (Resource::PublishedPattern, "path/@project"),
            (Resource::ReleasedBinary, "build/@time"),
        ] {
            assert!(
                parse(resource, input).is_err(),
                "accepted {input:?} for {resource:?}"
            );
        }
    }

    #[test]
    fn bounds_the_decoded_byte_length_before_trimming() {
        let value = "é".repeat((MAX_MATCH_BYTES - "@name=''".len()) / 2);
        let mut input = format!("@name='{value}'");
        assert_eq!(input.len(), MAX_MATCH_BYTES);
        assert_eq!(
            parse(Resource::Project, &input).expect("exact byte limit should parse"),
            eq(Field::Name, &value),
        );
        input.push(' ');
        assert!(parse(Resource::Project, &input).is_err());
    }

    #[test]
    fn bounds_delimiter_nesting_even_without_deeper_predicate_nodes() {
        for (depth, valid) in [
            (MAX_PREDICATE_DEPTH, true),
            (MAX_PREDICATE_DEPTH + 1, false),
        ] {
            let input = format!("{}*{}", "(".repeat(depth), ")".repeat(depth));
            assert_eq!(parse(Resource::Project, &input).is_ok(), valid);
            let nested = depth - 3;
            let input = format!(
                "([person[{}@userid{}]])",
                "(".repeat(nested),
                ")".repeat(nested)
            );
            assert_eq!(parse(Resource::Project, &input).is_ok(), valid);
        }
    }

    #[test]
    fn bounds_predicate_depth_including_the_leaf() {
        for (depth, valid) in [
            (MAX_PREDICATE_DEPTH, true),
            (MAX_PREDICATE_DEPTH + 1, false),
        ] {
            let input = format!("{}title{}", "not(".repeat(depth - 1), ")".repeat(depth - 1));
            assert_eq!(parse(Resource::Project, &input).is_ok(), valid);
        }
    }

    #[test]
    fn bounds_predicate_node_count_including_the_connective() {
        let mut input = vec!["@name"; MAX_PREDICATE_NODES - 1].join(" or ");
        let predicate = parse(Resource::Project, &input).expect("exact node limit should parse");
        assert_eq!(
            predicate,
            Predicate::Or(vec![
                Predicate::Exists(Field::Name);
                MAX_PREDICATE_NODES - 1
            ]),
        );
        input.push_str(" or @name");
        assert!(parse(Resource::Project, &input).is_err());
    }
}
