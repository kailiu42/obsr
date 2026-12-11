//! Finds verification markers in the source module trees of Cargo targets.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use syn::{
    Attribute, Expr, Item, ItemMod, Lit, LitBool, Meta, Token,
    parse::ParseStream,
    visit::{self, Visit},
};

/// Which verification build determines the known `cfg` values.
#[derive(Clone, Copy, Debug)]
pub(super) enum Environment {
    Kani,
    Proptest,
}

/// Verification markers found in the reachable source files.
#[derive(Debug, Default)]
pub(super) struct Scan {
    proofs: BTreeMap<PathBuf, bool>,
    has_property: bool,
}

impl Scan {
    /// Checks the union of the reachable candidates' module subtrees.
    ///
    /// Returns `None` if no candidate is reachable.
    pub(super) fn proofs_in(&self, module_files: &[PathBuf]) -> Option<bool> {
        let mut reachable = false;
        for path in module_files {
            if let Ok(path) = path.canonicalize()
                && let Some(&has_proof) = self.proofs.get(&path)
            {
                if has_proof {
                    return Some(true);
                }
                reachable = true;
            }
        }
        reachable.then_some(false)
    }

    /// Whether any reachable source contains a property marker.
    pub(super) fn has_property(&self) -> bool {
        self.has_property
    }
}

/// Scans the module trees rooted at the given Cargo target source files.
///
/// # Errors
///
/// Returns an error if a reachable source cannot be read or parsed or a module
/// cannot be resolved unambiguously.
pub(super) fn scan(roots: &[PathBuf], env: Environment) -> Result<Scan> {
    let mut scanner = Scanner {
        env,
        active: Vec::new(),
        result: Scan::default(),
    };
    for path in roots {
        scanner.scan_file(path, parent_directory(path)?)?;
    }
    Ok(scanner.result)
}

fn parent_directory(path: &Path) -> Result<&Path> {
    path.parent()
        .with_context(|| format!("Rust source has no parent directory: {}", path.display()))
}

struct Scanner {
    env: Environment,
    active: Vec<PathBuf>,
    result: Scan,
}

impl Scanner {
    fn scan_file(&mut self, path: &Path, module_dir: &Path) -> Result<bool> {
        // Canonicalize for identity, but resolve children relative to the path
        // in the module declaration, not the destination of a symlink.
        let key = path
            .canonicalize()
            .with_context(|| format!("resolve Rust source {}", path.display()))?;
        if self.active.contains(&key) {
            bail!("circular Rust module inclusion: {}", path.display());
        }

        let source = fs::read_to_string(path)
            .with_context(|| format!("read Rust source {}", path.display()))?;
        let syntax = syn::parse_file(&source)
            .with_context(|| format!("parse Rust source {}", path.display()))?;
        let attrs = Attributes::read(&syntax.attrs, self.env, false).with_context(|| {
            format!("evaluate crate or module attributes in {}", path.display())
        })?;
        if attrs.enabled == Truth::False {
            return Ok(false);
        }
        if matches!(self.env, Environment::Proptest) {
            self.result.has_property |= attrs.marker;
        }

        self.active.push(key);
        let proofs = SourceVisitor::scan(
            self,
            Scope {
                file: path,
                module_dir,
                inline: false,
                block: false,
            },
            &syntax.items,
        )
        .with_context(|| format!("scan verification markers in {}", path.display()));
        let key = self
            .active
            .pop()
            .expect("scanning a file adds it to the active stack");
        let proofs = proofs?;
        self.result
            .proofs
            .entry(key)
            .and_modify(|found| *found |= proofs)
            .or_insert(proofs);
        Ok(proofs)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    True,
    False,
    Unknown,
}

impl Truth {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    fn or(self, other: Self) -> Self {
        self.not().and(other.not()).not()
    }
}

impl Environment {
    fn predicate(self, input: ParseStream<'_>) -> syn::Result<Truth> {
        if input.peek(LitBool) {
            let literal: LitBool = input.parse()?;
            return Ok(if literal.value() {
                Truth::True
            } else {
                Truth::False
            });
        }
        let meta: Meta = input.parse()?;
        let path = meta.path();
        match &meta {
            Meta::Path(_) => Ok(match self {
                Self::Kani if path.is_ident("kani") => Truth::True,
                Self::Proptest if path.is_ident("test") => Truth::True,
                _ if ["kani", "test", "obsr_kani_deep", "loom", "miri"]
                    .into_iter()
                    .any(|name| path.is_ident(name)) =>
                {
                    Truth::False
                }
                _ => Truth::Unknown,
            }),
            Meta::List(list) if path.is_ident("not") => {
                list.parse_args_with(|input: ParseStream<'_>| {
                    let value = self.predicate(input)?.not();
                    if input.peek(Token![,]) {
                        input.parse::<Token![,]>()?;
                    }
                    Ok(value)
                })
            }
            Meta::List(list) if path.is_ident("all") || path.is_ident("any") => {
                let all = path.is_ident("all");
                list.parse_args_with(|input: ParseStream<'_>| {
                    let mut value = if all { Truth::True } else { Truth::False };
                    while !input.is_empty() {
                        let operand = self.predicate(input)?;
                        value = if all {
                            value.and(operand)
                        } else {
                            value.or(operand)
                        };
                        if !input.is_empty() {
                            input.parse::<Token![,]>()?;
                        }
                    }
                    Ok(value)
                })
            }
            _ => Ok(Truth::Unknown),
        }
    }

    fn marker(self, path: &syn::Path) -> bool {
        match self {
            Self::Kani => {
                let mut segments = path.segments.iter();
                segments
                    .next()
                    .is_some_and(|segment| segment.ident == "kani")
                    && segments
                        .next()
                        .is_some_and(|segment| segment.ident == "proof")
                    && segments.next().is_none()
            }
            Self::Proptest => path.is_ident("property_test"),
        }
    }
}

struct Attributes {
    enabled: Truth,
    marker: bool,
    path: Option<syn::Result<PathBuf>>,
}

impl Attributes {
    fn new() -> Self {
        Self {
            enabled: Truth::True,
            marker: false,
            path: None,
        }
    }

    fn read(attrs: &[Attribute], env: Environment, module: bool) -> syn::Result<Self> {
        let mut state = Self::new();
        for attr in attrs {
            state.apply(&attr.meta, env, module)?;
            if state.enabled == Truth::False {
                break;
            }
        }
        Ok(state)
    }

    fn apply(&mut self, meta: &Meta, env: Environment, module: bool) -> syn::Result<()> {
        let path = meta.path();
        if path.is_ident("cfg") {
            let predicate = meta
                .require_list()?
                .parse_args_with(|input: ParseStream<'_>| env.predicate(input))?;
            self.enabled = self.enabled.and(predicate);
        } else if path.is_ident("cfg_attr") {
            let (guard, branch) =
                meta.require_list()?
                    .parse_args_with(|input: ParseStream<'_>| {
                        let guard = env.predicate(input)?;
                        let mut branch = Self::new();
                        while !input.is_empty() {
                            input.parse::<Token![,]>()?;
                            if input.is_empty() {
                                break;
                            }
                            let attr = input.parse()?;
                            if guard != Truth::False && branch.enabled != Truth::False {
                                branch.apply(&attr, env, module)?;
                            }
                        }
                        Ok((guard, branch))
                    })?;
            // Generated attributes cannot affect the item when the guard is
            // false, or earn credit on a branch which disables the item.
            self.enabled = self.enabled.and(guard.not().or(branch.enabled));
            if guard != Truth::False && branch.enabled != Truth::False {
                self.marker |= branch.marker;
                if let Some(path) = branch.path {
                    self.add_path(path, meta, guard);
                }
            }
        } else if env.marker(path) {
            self.marker = true;
        } else if module && path.is_ident("path") {
            self.add_path(string_path(meta), meta, Truth::True);
        }
        Ok(())
    }

    fn add_path(&mut self, path: syn::Result<PathBuf>, meta: &Meta, guard: Truth) {
        let path = match guard {
            Truth::Unknown => Err(syn::Error::new_spanned(
                meta,
                "cannot resolve a module #[path] under an unknown cfg_attr predicate",
            )),
            _ if self.path.is_some() => Err(syn::Error::new_spanned(
                meta,
                "multiple potentially active #[path] attributes on a module",
            )),
            _ => path,
        };
        self.path = Some(path);
    }
}

fn string_path(meta: &Meta) -> syn::Result<PathBuf> {
    if let Meta::NameValue(value) = meta
        && let Expr::Lit(expr) = &value.value
        && let Lit::Str(path) = &expr.lit
    {
        return Ok(PathBuf::from(path.value()));
    }
    Err(syn::Error::new_spanned(
        meta,
        "module #[path] must be a string literal",
    ))
}

struct Scope<'a> {
    file: &'a Path,
    module_dir: &'a Path,
    inline: bool,
    block: bool,
}

struct SourceVisitor<'a, 'src> {
    scanner: &'a mut Scanner,
    scope: Scope<'src>,
    proofs: bool,
    error: Option<anyhow::Error>,
}

impl SourceVisitor<'_, '_> {
    fn scan(scanner: &mut Scanner, scope: Scope<'_>, items: &[Item]) -> Result<bool> {
        let mut visitor = SourceVisitor {
            scanner,
            scope,
            proofs: false,
            error: None,
        };
        for item in items {
            visitor.visit_item(item);
            if let Some(error) = visitor.error.take() {
                return Err(error);
            }
        }
        Ok(visitor.proofs)
    }

    fn attrs(&mut self, attrs: &[Attribute], module: bool) -> Option<Attributes> {
        if self.error.is_some() {
            return None;
        }
        match Attributes::read(attrs, self.scanner.env, module) {
            Ok(state) if state.enabled != Truth::False => {
                if matches!(self.scanner.env, Environment::Proptest) {
                    self.scanner.result.has_property |= state.marker;
                }
                Some(state)
            }
            Ok(_) => None,
            Err(error) => {
                self.error = Some(error.into());
                None
            }
        }
    }

    fn enabled(&mut self, attrs: &[Attribute]) -> bool {
        self.error.is_none() && (attrs.is_empty() || self.attrs(attrs, false).is_some())
    }

    fn scan_module(
        &mut self,
        module: &ItemMod,
        path: Option<syn::Result<PathBuf>>,
    ) -> Result<bool> {
        let name = module.ident.to_string();
        let name = name.strip_prefix("r#").unwrap_or(&name);
        if path.is_some() && (self.scope.inline || module.content.is_some() || self.scope.block) {
            bail!("unsupported #[path] on or inside inline or block-scoped module {name}");
        }
        if let Some((_, items)) = &module.content {
            return Self::scan(
                self.scanner,
                Scope {
                    file: self.scope.file,
                    module_dir: &self.scope.module_dir.join(name),
                    inline: true,
                    block: self.scope.block,
                },
                items,
            );
        }
        if let Some(path) = path {
            let path = parent_directory(self.scope.file)?.join(path?);
            // A path override gives the module the same lookup rules as mod.rs.
            return self.scanner.scan_file(&path, parent_directory(&path)?);
        }
        if self.scope.block {
            bail!("external module {name} is not supported in a block");
        }
        let module_dir = self.scope.module_dir.join(name);
        let flat = self.scope.module_dir.join(format!("{name}.rs"));
        let nested = module_dir.join("mod.rs");
        let file = match (flat.try_exists()?, nested.try_exists()?) {
            (true, false) => &flat,
            (false, true) => &nested,
            (true, true) => bail!(
                "ambiguous Rust module {name}: both {} and {} exist",
                flat.display(),
                nested.display()
            ),
            (false, false) => bail!(
                "cannot find Rust module {name}: expected {} or {}",
                flat.display(),
                nested.display()
            ),
        };
        self.scanner.scan_file(file, &module_dir)
    }

    fn property_macro(&mut self, mac: &syn::Macro) {
        if matches!(self.scanner.env, Environment::Proptest)
            && mac.path.segments.last().is_some_and(|segment| {
                segment.ident == "proptest" || segment.ident == "prop_state_machine"
            })
        {
            self.scanner.result.has_property = true;
        }
    }
}

// Syn exposes attribute lists on each concrete node but not on their enums.
macro_rules! node_attrs {
    ($node:expr, $kind:ident { $($variant:ident),+ $(,)? }) => {
        match $node {
            $(syn::$kind::$variant(node) => node.attrs.as_slice(),)+
            _ => &[],
        }
    };
}

macro_rules! gated_visits {
    ($ast:lifetime; $($method:ident($ty:ident) $( { $($variant:ident),+ $(,)? } )?),+ $(,)?) => {
        $(
            fn $method(&mut self, node: &$ast syn::$ty) {
                let attrs = gated_visits!(@attrs node, $ty $({ $($variant),+ })?);
                if self.enabled(attrs) {
                    visit::$method(self, node);
                }
            }
        )+
    };
    (@attrs $node:ident, $ty:ident { $($variant:ident),+ }) => {
        node_attrs!($node, $ty { $($variant),+ })
    };
    (@attrs $node:ident, $ty:ident) => {
        &$node.attrs
    };
}

impl<'ast> Visit<'ast> for SourceVisitor<'_, '_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = node_attrs!(
            node,
            Item {
                Const,
                Enum,
                ExternCrate,
                Fn,
                ForeignMod,
                Impl,
                Macro,
                Mod,
                Static,
                Struct,
                Trait,
                TraitAlias,
                Type,
                Union,
                Use,
            }
        );
        let Some(attrs) = self.attrs(attrs, matches!(node, Item::Mod(_))) else {
            return;
        };
        if let Item::Mod(module) = node {
            match self.scan_module(module, attrs.path) {
                Ok(proofs) => self.proofs |= proofs,
                Err(error) => self.error = Some(error),
            }
            return;
        }
        if matches!(self.scanner.env, Environment::Kani) && matches!(node, Item::Fn(_)) {
            self.proofs |= attrs.marker;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        let attrs = node_attrs!(
            node,
            Expr {
                Array,
                Assign,
                Async,
                Await,
                Binary,
                Block,
                Break,
                Call,
                Cast,
                Closure,
                Const,
                Continue,
                Field,
                ForLoop,
                Group,
                If,
                Index,
                Infer,
                Let,
                Lit,
                Loop,
                Macro,
                Match,
                MethodCall,
                Paren,
                Path,
                Range,
                RawAddr,
                Reference,
                Repeat,
                Return,
                Struct,
                Try,
                TryBlock,
                Tuple,
                Unary,
                Unsafe,
                While,
                Yield,
            }
        );
        if self.enabled(attrs) {
            if let Expr::Macro(node) = node {
                self.property_macro(&node.mac);
            } else {
                visit::visit_expr(self, node);
            }
        }
    }

    gated_visits! { 'ast;
        visit_foreign_item(ForeignItem) { Fn, Macro, Static, Type },
        visit_impl_item(ImplItem) { Const, Fn, Macro, Type },
        visit_trait_item(TraitItem) { Const, Fn, Macro, Type },
        visit_pat(Pat) {
            Const, Guard, Ident, Lit, Macro, Or, Paren, Path, Range, Reference,
            Rest, Slice, Struct, Tuple, TupleStruct, Type, Wild,
        },
        visit_arm(Arm),
        visit_field(Field),
        visit_field_pat(FieldPat),
        visit_field_value(FieldValue),
        visit_local(Local),
        visit_variant(Variant),
    }

    fn visit_generic_param(&mut self, node: &'ast syn::GenericParam) {
        let attrs = match node {
            syn::GenericParam::Const(node) => &node.attrs,
            syn::GenericParam::Lifetime(node) => &node.attrs,
            syn::GenericParam::Type(node) => &node.attrs,
        };
        if self.enabled(attrs) {
            visit::visit_generic_param(self, node);
        }
    }

    fn visit_fn_arg(&mut self, node: &'ast syn::FnArg) {
        let attrs = match node {
            syn::FnArg::Receiver(node) => &node.attrs,
            syn::FnArg::Typed(node) => &node.attrs,
        };
        if self.enabled(attrs) {
            visit::visit_fn_arg(self, node);
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let previous = self.scope.block;
        self.scope.block = true;
        visit::visit_block(self, node);
        self.scope.block = previous;
    }

    // Attributes have already been handled on their containing nodes. Do not
    // look for test code inside attribute payloads or opaque macro inputs.
    fn visit_attribute(&mut self, _: &'ast Attribute) {}

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        self.property_macro(&node.mac);
    }

    fn visit_foreign_item_macro(&mut self, node: &'ast syn::ForeignItemMacro) {
        self.property_macro(&node.mac);
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        self.property_macro(&node.mac);
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        self.property_macro(&node.mac);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        if self.enabled(&node.attrs) {
            self.property_macro(&node.mac);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, file: &str, source: &str) -> Result<PathBuf> {
        let path = dir.join(file);
        fs::create_dir_all(parent_directory(&path)?)?;
        fs::write(&path, source)?;
        Ok(path)
    }

    #[test]
    fn reachable_module_subtrees_and_path_overrides() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let root = write(
            dir,
            "lib.rs",
            r#"
            mod flat;
            mod tree;
            mod inline { mod child; }
            mod r#type;
            #[cfg_attr(kani, path = "renamed/source.rs")]
            mod renamed;
            #[cfg(test)]
            mod orphan;
            "#,
        )?;
        let flat = write(
            dir,
            "flat.rs",
            r#"mod nested; #[path = "sibling.rs"] mod alias;"#,
        )?;
        let nested = write(dir, "flat/nested.rs", "#[kani::proof] fn proof() {}")?;
        let sibling = write(dir, "sibling.rs", "")?;
        let tree = write(dir, "tree/mod.rs", "mod leaf;")?;
        write(dir, "tree/leaf.rs", "")?;
        let inline_child = write(dir, "inline/child.rs", "#[kani::proof] fn proof() {}")?;
        let raw_name = write(dir, "type.rs", "")?;
        let renamed = write(dir, "renamed/source.rs", "mod nested;")?;
        write(dir, "renamed/nested.rs", "#[kani::proof] fn proof() {}")?;
        let orphan = write(dir, "orphan.rs", "#[kani::proof] fn proof() {}")?;
        write(dir, "unlinked.rs", "fn malformed(")?;

        let found = scan(std::slice::from_ref(&root), Environment::Kani)?;
        assert_eq!(found.proofs_in(&[root]), Some(true));
        assert_eq!(found.proofs_in(&[flat, nested]), Some(true));
        assert_eq!(
            found.proofs_in(&[dir.join("flat/../flat.rs")]),
            Some(true),
            "candidates and traversed source paths use the same identity"
        );
        assert_eq!(found.proofs_in(&[sibling, raw_name]), Some(false));
        assert_eq!(found.proofs_in(std::slice::from_ref(&tree)), Some(false));
        assert_eq!(found.proofs_in(&[inline_child]), Some(true));
        assert_eq!(found.proofs_in(&[renamed]), Some(true));
        assert_eq!(found.proofs_in(std::slice::from_ref(&orphan)), None);
        assert_eq!(found.proofs_in(&[orphan, tree]), Some(false));
        Ok(())
    }

    #[test]
    fn kani_excludes_nonfree_and_known_inactive_proofs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let root = write(dir, "lib.rs", "mod excluded; mod included; mod disabled;")?;
        let excluded = write(
            dir,
            "excluded.rs",
            r#"
            #[cfg(any(test, obsr_kani_deep, loom, miri))]
            #[kani::proof]
            fn alternate_environment() {}
            #[cfg(all(test, feature = "unknown"))]
            #[kani::proof]
            fn false_dominates() {}
            #[cfg_attr(kani, cfg(test), kani::proof)]
            fn disabled_by_cfg_attr() {}
            #[cfg_attr(feature = "unknown", cfg(false), kani::proof)]
            fn conditional_proof_only_on_disabled_branch() {}
            #[cfg_attr(test, kani::proof)]
            fn no_proof_attribute() {}
            #[kani::proof_for_contract(check)]
            fn contract() {}
            #[cfg(obsr_kani_deep)]
            mod deep {
                #[kani::proof]
                fn expensive() {}
                mod not_loaded;
            }
            #[cfg(any(false, test))]
            mod disabled_parent {
                #[kani::proof]
                fn inactive() {}
            }
            #[cfg(any())]
            mod empty_disjunction;
            impl Subject {
                #[kani::proof]
                fn associated() {}
            }
            trait SubjectTrait {
                #[kani::proof]
                fn associated() {}
            }
            "#,
        )?;
        let included = write(
            dir,
            "included.rs",
            r#"
            #[cfg(all(all(), any(test, feature = "unknown")))]
            #[cfg_attr(kani, cfg_attr(not(miri), ::kani::proof))]
            fn conditional() {}
            "#,
        )?;
        let disabled = write(
            dir,
            "disabled.rs",
            "#![cfg(test)] #[kani::proof] fn proof() {}",
        )?;
        let found = scan(&[root], Environment::Kani)?;
        assert_eq!(found.proofs_in(&[excluded]), Some(false));
        assert_eq!(found.proofs_in(&[included]), Some(true));
        assert_eq!(found.proofs_in(&[disabled]), None);
        Ok(())
    }

    #[test]
    fn proptest_counts_item_statement_expression_and_attribute_markers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let root = write(dir, "lib.rs", "#![cfg(test)] mod inline { mod checks; }")?;
        for source in [
            "proptest::proptest! {}",
            "fn test() { prop_state_machine!(); }",
            "fn test() { let _ = proptest!(); }",
            "#[cfg_attr(test, property_test)] fn property() {}",
            "#[cfg(feature = \"unknown\")] proptest! {}",
            "#[cfg_attr(feature = \"unknown\", property_test)] fn property() {}",
        ] {
            write(dir, "inline/checks.rs", source)?;
            assert!(
                scan(std::slice::from_ref(&root), Environment::Proptest)?.has_property(),
                "missed reachable marker in {source}"
            );
        }
        Ok(())
    }

    #[test]
    fn proptest_ignores_inactive_code_and_non_markers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = write(
            temp.path(),
            "lib.rs",
            r##"
            #[cfg(not(test))]
            mod missing;
            #[cfg(any(kani, obsr_kani_deep, loom, miri))]
            proptest! {}
            #[cfg_attr(test, cfg(not(test)))]
            proptest! {}
            #[cfg_attr(not(test), property_test)]
            fn no_property_attribute() {}
            fn ordinary() {
                // proptest! {}
                let _ = "#[property_test]";
                #[cfg(not(test))]
                prop_state_machine!();
                #[cfg_attr(test, cfg(not(test)))]
                let _ = proptest!();
                let _ = [
                    #[cfg(not(test))]
                    proptest!(),
                ];
                match () {
                    #[cfg(not(test))]
                    () => prop_state_machine!(),
                    proptest!() => {},
                    _ => {},
                }
                wrapper!(proptest!());
            }
            impl Subject {
                #[cfg(not(test))]
                fn inactive() { proptest!(); }
            }
            #[doc = proptest!()]
            type NotAMarker = proptest!();
            macro_rules! wrapper { () => { proptest!() } }
            "##,
        )?;
        assert!(!scan(&[root], Environment::Proptest)?.has_property());
        Ok(())
    }

    #[test]
    fn fails_closed_on_unsupported_paths_but_skips_inactive_ones() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for source in [
            r#"#[path = "directory"] mod inline {}"#,
            r#"mod inline { #[path = "other.rs"] mod nested; }"#,
            r#"mod inline { #[cfg_attr(kani, path = "other.rs")] mod nested; }"#,
        ] {
            let root = write(temp.path(), "lib.rs", source)?;
            let error = scan(&[root], Environment::Kani)
                .expect_err("an active path override on or inside an inline module must fail");
            assert!(format!("{error:#}").contains("unsupported #[path]"));
        }
        let root = write(
            temp.path(),
            "lib.rs",
            r#"
            #[path = "directory"]
            #[cfg(not(kani))]
            mod inline {}
            mod outer {
                #[cfg_attr(test, path = "missing.rs")]
                mod nested {}
            }
            "#,
        )?;
        assert_eq!(
            scan(std::slice::from_ref(&root), Environment::Kani)?.proofs_in(&[root]),
            Some(false)
        );
        let root = write(
            temp.path(),
            "lib.rs",
            r#"#[cfg_attr(feature = "unknown", path = "somewhere.rs")] mod a;"#,
        )?;
        let error = scan(&[root], Environment::Kani)
            .expect_err("a conditional path without a known value must fail");
        assert!(format!("{error:#}").contains("unknown cfg_attr predicate"));
        Ok(())
    }

    #[test]
    fn reachable_invalid_sources_report_the_offending_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = write(temp.path(), "lib.rs", "mod broken;")?;
        write(temp.path(), "broken.rs", "fn invalid {")?;
        let error = scan(&[root], Environment::Kani).expect_err("reachable file is malformed");
        assert!(format!("{error:#}").contains("parse Rust source"));
        assert!(format!("{error:#}").contains("broken.rs"));
        Ok(())
    }
}
