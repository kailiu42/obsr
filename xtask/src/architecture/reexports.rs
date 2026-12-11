use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};

use syn::{
    Attribute, Ident, Item, Token, UseTree, Visibility, braced,
    buffer::Cursor,
    parse::{ParseStream, Parser},
    token::Brace,
};

/// Checks public imports for forbidden crate names and aliases defined in the same module.
pub(super) fn validate_source(
    path: &Path,
    source: &str,
    forbidden: &BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    let result = syn::parse_file(source)
        .and_then(|file| scan_module(&file.items, path, forbidden, violations));
    if let Err(error) = result {
        violations.push(format!(
            "{}: cannot parse Rust source to check public re-exports: {error}",
            path.display()
        ));
    }
}

enum Root {
    External,
    Unqualified,
    Local,
}

struct Import {
    root: Root,
    head: String,
    binding: Option<String>,
    public_path: Option<String>,
}

impl Import {
    fn forbidden_origin<'a>(
        &self,
        forbidden: &'a BTreeSet<String>,
        aliases: &BTreeMap<&str, &'a str>,
    ) -> Option<&'a str> {
        let external = || forbidden.get(&self.head).map(String::as_str);
        let local = || aliases.get(self.head.as_str()).copied();
        match self.root {
            Root::External => external(),
            Root::Unqualified => local().or_else(external),
            Root::Local => local(),
        }
    }
}

fn scan_module(
    items: &[Item],
    path: &Path,
    forbidden: &BTreeSet<String>,
    violations: &mut Vec<String>,
) -> syn::Result<()> {
    let mut imports = Vec::new();
    for item in items {
        match item {
            Item::Use(item) => collect_use_tree(
                &item.tree,
                item.leading_colon.is_some(),
                &item.vis,
                &mut Vec::new(),
                &mut imports,
            ),
            Item::ExternCrate(item) => {
                let alias = item.rename.as_ref().map_or(&item.ident, |(_, alias)| alias);
                imports.push(Import {
                    root: Root::External,
                    head: ident_name(&item.ident),
                    binding: binding_name(alias),
                    public_path: matches!(item.vis, Visibility::Public(_))
                        .then(|| format!("extern crate {}", item.ident)),
                });
            }
            Item::Mod(item) => {
                if let Some((_, nested)) = &item.content {
                    scan_module(nested, path, forbidden, violations)?;
                }
            }
            Item::Verbatim(tokens) => {
                (|input: ParseStream<'_>| {
                    input.call(Attribute::parse_outer)?;
                    let vis: Visibility = input.parse()?;
                    if !input.peek(Token![use]) {
                        return input.step(|_| Ok(((), Cursor::empty())));
                    }
                    input.parse::<Token![use]>()?;
                    collect_verbatim_use_tree(input, false, &vis, &mut imports)?;
                    input.parse::<Token![;]>()?;
                    Ok(())
                })
                .parse2(tokens.clone())?;
            }
            _ => {}
        }
    }

    // Imports can refer to bindings declared later, so follow aliases until no
    // additional binding in this module can be traced to a forbidden crate.
    let mut aliases = BTreeMap::new();
    loop {
        let previous = aliases.len();
        for import in &imports {
            if let Some(binding) = import.binding.as_deref()
                && !aliases.contains_key(binding)
                && let Some(origin) = import.forbidden_origin(forbidden, &aliases)
            {
                aliases.insert(binding, origin);
            }
        }
        if aliases.len() == previous {
            break;
        }
    }

    for import in &imports {
        if let Some(target) = &import.public_path
            && let Some(origin) = import.forbidden_origin(forbidden, &aliases)
        {
            violations.push(format!(
                "{}: public re-export `{target}` of forbidden crate `{origin}`",
                path.display()
            ));
        }
    }
    Ok(())
}

// Syn emits a verbatim item for `use {::a::Item, b::Other}`. Parse the
// leading colons in those groups and keep using Syn's AST for the branches.
fn collect_verbatim_use_tree(
    input: ParseStream<'_>,
    absolute: bool,
    vis: &Visibility,
    imports: &mut Vec<Import>,
) -> syn::Result<()> {
    let absolute = input.parse::<Option<Token![::]>>()?.is_some() || absolute;
    if input.peek(Brace) {
        let content;
        braced!(content in input);
        while !content.is_empty() {
            collect_verbatim_use_tree(&content, absolute, vis, imports)?;
            if !content.is_empty() {
                content.parse::<Token![,]>()?;
            }
        }
    } else {
        let tree = input.parse::<UseTree>()?;
        collect_use_tree(&tree, absolute, vis, &mut Vec::new(), imports);
    }
    Ok(())
}

fn collect_use_tree<'a>(
    tree: &'a UseTree,
    absolute: bool,
    vis: &Visibility,
    prefix: &mut Vec<&'a Ident>,
    imports: &mut Vec<Import>,
) {
    let (tail, binding) = match tree {
        UseTree::Path(path) => {
            prefix.push(&path.ident);
            collect_use_tree(&path.tree, absolute, vis, prefix, imports);
            prefix.pop();
            return;
        }
        UseTree::Group(group) => {
            for branch in &group.items {
                collect_use_tree(branch, absolute, vis, prefix, imports);
            }
            return;
        }
        UseTree::Name(name) if name.ident == "self" => (None, prefix.last().copied()),
        UseTree::Name(name) => (Some(&name.ident), Some(&name.ident)),
        UseTree::Rename(rename) if rename.ident == "self" => (None, Some(&rename.rename)),
        UseTree::Rename(rename) => (Some(&rename.ident), Some(&rename.rename)),
        UseTree::Glob(_) => (None, None),
    };

    let segments = prefix.iter().copied().chain(tail);
    let mut head_segments = segments.clone();
    let Some(first) = head_segments.next() else {
        return;
    };
    let (root, head) = if absolute {
        (Root::External, first)
    } else if first == "self" {
        let Some(local) = head_segments.next() else {
            return;
        };
        (Root::Local, local)
    } else if first == "crate" || first == "super" {
        return;
    } else {
        (Root::Unqualified, first)
    };
    let public_path = matches!(vis, Visibility::Public(_)).then(|| {
        let mut path = String::new();
        if absolute {
            path.push_str("::");
        }
        for (index, segment) in segments.enumerate() {
            if index != 0 {
                path.push_str("::");
            }
            write!(path, "{segment}").expect("writing to a String cannot fail");
        }
        if matches!(tree, UseTree::Glob(_)) {
            path.push_str("::*");
        }
        path
    });
    imports.push(Import {
        root,
        head: ident_name(head),
        binding: binding.and_then(binding_name),
        public_path,
    });
}

fn ident_name(ident: &Ident) -> String {
    let mut name = ident.to_string();
    if name.starts_with("r#") {
        name.drain(..2);
    }
    name
}

fn binding_name(ident: &Ident) -> Option<String> {
    (ident != "_").then(|| ident_name(ident))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "crates/obsr-backend/src/adapter.rs";

    fn violations(source: &str) -> Vec<String> {
        let forbidden = BTreeSet::from(["source_lib".to_owned(), "source_renamed".to_owned()]);
        let mut violations = Vec::new();
        validate_source(Path::new(PATH), source, &forbidden, &mut violations);
        violations
    }

    #[test]
    fn reports_direct_imports_and_extern_crates() {
        for (source, target, origin) in [
            (
                "pub use source_lib::Item;",
                "source_lib::Item",
                "source_lib",
            ),
            (
                "pub use ::source_renamed::Other;",
                "::source_renamed::Other",
                "source_renamed",
            ),
            (
                "pub use r#source_lib::Item;",
                "r#source_lib::Item",
                "source_lib",
            ),
            ("pub use source_lib;", "source_lib", "source_lib"),
            (
                "pub extern crate source_renamed as renamed;",
                "extern crate source_renamed",
                "source_renamed",
            ),
            (
                "pub extern crate r#source_lib;",
                "extern crate r#source_lib",
                "source_lib",
            ),
        ] {
            assert_eq!(
                violations(source),
                [format!(
                    "{PATH}: public re-export `{target}` of forbidden crate `{origin}`"
                )],
                "{source}"
            );
        }
    }

    #[test]
    fn reports_only_forbidden_group_branches() {
        let source = r"
            pub use {obsr_model::Allowed, source_lib::{self as renamed, branch::{*, Trait as _}}};
            pub use {::{source_renamed::*, obsr_model::Allowed}, source_lib::self};
            pub use ::{obsr_model::Allowed, source_renamed::Item as Alias};
        ";
        let expected = [
            ("source_lib", "source_lib"),
            ("source_lib::branch::*", "source_lib"),
            ("source_lib::branch::Trait", "source_lib"),
            ("::source_renamed::*", "source_renamed"),
            ("source_lib", "source_lib"),
            ("::source_renamed::Item", "source_renamed"),
        ];
        assert_eq!(
            violations(source),
            expected.map(|(target, origin)| {
                format!("{PATH}: public re-export `{target}` of forbidden crate `{origin}`")
            })
        );
    }

    #[test]
    fn follows_aliases_until_fixed_point_in_each_inline_module() {
        let source = r"
            use obsr_model as local;
            mod outer {
                mod inner {
                    pub use r#last::Item;
                    pub(in self) use self::middle as last;
                    pub(super) use first as r#middle;
                    use {::source_lib::{self as first}};
                }
                pub use local::Allowed;
                use obsr_model as last;
                pub use last::Allowed;
            }
            mod sibling {
                use obsr_model as first;
                pub use self::first::Allowed;
            }
        ";
        assert_eq!(
            violations(source),
            [format!(
                "{PATH}: public re-export `r#last::Item` of forbidden crate `source_lib`"
            )]
        );
    }

    #[test]
    fn follows_extern_crate_bindings_and_unrenamed_imports() {
        let source = r"
            pub use exported as Another;
            pub use Bound;
            pub use private_alias::Bound;
            pub use renamed::Other as exported;
            pub(crate) extern crate source_renamed as renamed;
            extern crate source_lib as private_alias;
            use renamed::Bound;
        ";
        let expected = [
            ("exported", "source_renamed"),
            ("Bound", "source_renamed"),
            ("private_alias::Bound", "source_lib"),
            ("renamed::Other", "source_renamed"),
        ];
        assert_eq!(
            violations(source),
            expected.map(|(target, origin)| {
                format!("{PATH}: public re-export `{target}` of forbidden crate `{origin}`")
            })
        );
    }

    #[test]
    fn ignores_nonpublic_imports_and_non_import_text() {
        let source = r#"
            // pub use source_lib::*;
            /* pub extern crate source_lib; */
            /// pub use source_renamed::Other;
            #[doc = "pub use source_lib::*;"]
            const EXAMPLE: &str = "pub extern crate source_renamed;";
            use source_lib::Private;
            pub(crate) use source_lib::CrateOnly;
            pub(self) use source_lib::SelfOnly;
            mod child {
                pub(super) use source_lib::ParentOnly;
                pub(in crate) use source_lib::CratePathOnly;
                pub(crate) extern crate source_renamed as hidden;
            }
            pub use obsr_model::source_lib;
            pub use source_renamed::{};
        "#;
        assert!(violations(source).is_empty());
    }

    #[test]
    fn separates_absolute_crates_from_module_aliases() {
        let source = r"
            use source_lib as local_alias;
            pub use {::local_alias::Allowed, ::obsr_model::Allowed};
            pub use obsr_model::source_renamed as Safe;
        ";
        assert!(violations(source).is_empty());
    }

    #[test]
    fn rejects_unparseable_source_with_its_path() {
        let diagnostics = violations("pub use source_lib::;");
        assert!(
            matches!(diagnostics.as_slice(), [one] if one.starts_with(&format!(
                "{PATH}: cannot parse Rust source to check public re-exports:"
            ))),
            "{diagnostics:?}"
        );
    }
}
