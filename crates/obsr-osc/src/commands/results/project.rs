use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Write;

use anyhow::Result;
use obsr_model::xml::ResultList;

use super::{Args, statuses};

const SYMBOLS: &[(&str, char)] = &[
    ("succeeded", '.'),
    ("disabled", ' '),
    ("expansion error", 'U'),
    ("unresolvable", 'U'),
    ("failed", 'F'),
    ("broken", 'B'),
    ("blocked", 'b'),
    ("building", '%'),
    ("finished", 'f'),
    ("scheduled", 's'),
    ("locked", 'L'),
    ("excluded", 'x'),
    ("dispatching", 'd'),
    ("signing", 'S'),
];

const PACKAGES_PER_TABLE: usize = 40;

struct Target<'a> {
    repo: &'a str,
    arch: &'a str,
    state: Cow<'a, str>,
}

#[derive(Default)]
struct Package<'a> {
    name: &'a str,
    statuses: Vec<(usize, &'a str)>,
}

impl Package<'_> {
    fn status(&self, target: usize) -> Option<&str> {
        let index = self
            .statuses
            .binary_search_by_key(&target, |(id, _)| *id)
            .ok()?;
        Some(self.statuses[index].1)
    }
}

pub(super) fn print(
    out: &mut impl Write,
    results: &ResultList,
    args: &Args,
    code: Option<&str>,
    quiet: bool,
) -> Result<()> {
    if results.results.is_empty() {
        return Ok(writeln!(out)?);
    }
    let mut targets = Vec::new();
    let mut packages: Vec<Package<'_>> = Vec::new();
    let mut package_ids = HashMap::new();
    let mut brief_order = Vec::new();
    for result in &results.results {
        let repo = result.repository.as_str();
        let arch = result.arch.as_str();
        let mut id = None;
        if (args.repositories.is_empty() || args.repositories.iter().any(|value| value == repo))
            && (args.arches.is_empty() || args.arches.iter().any(|value| value == arch))
        {
            let state = if result.dirty == Some(true) {
                "outdated"
            } else {
                result.state.as_ref().map_or("None", |state| state.as_str())
            };
            let state = match result
                .details
                .as_deref()
                .filter(|detail| !detail.is_empty())
            {
                Some(detail) => Cow::Owned(format!("{state} details: {detail}")),
                None => Cow::Borrowed(state),
            };
            id = Some(targets.len());
            targets.push(Target { repo, arch, state });
        }
        for status in statuses(result) {
            let name = status
                .package
                .as_ref()
                .map_or("None", |package| package.as_str());
            let package_id = *package_ids.entry(name).or_insert_with(|| {
                let index = packages.len();
                packages.push(Package {
                    name,
                    statuses: Vec::new(),
                });
                index
            });
            if let Some(id) = id {
                let code = status.code.as_ref().map_or("None", |code| code.as_str());
                let statuses = &mut packages[package_id].statuses;
                if statuses.is_empty() {
                    brief_order.push(package_id);
                }
                if let Some((_, previous)) =
                    statuses.last_mut().filter(|(last_id, _)| *last_id == id)
                {
                    *previous = code;
                } else {
                    statuses.push((id, code));
                }
            }
        }
    }

    let code = code.filter(|code| !code.is_empty());
    let symbol = code.and_then(|code| {
        let mut chars = code.chars();
        let symbol = chars.next()?;
        (chars.next().is_none() && SYMBOLS.iter().any(|(_, known)| *known == symbol))
            .then_some(symbol)
    });
    let matches = |status: &str| match (symbol, code) {
        (Some(symbol), _) => SYMBOLS.contains(&(status, symbol)),
        (None, Some(code)) => code == status,
        (None, None) => true,
    };

    if (args.brief || args.failed) && !args.csv {
        let mut printed = false;
        for id in brief_order {
            let package = &packages[id];
            for &(id, status) in &package.statuses {
                if matches(status) {
                    let Target { repo, arch, .. } = targets[id];
                    writeln!(out, "{} {repo} {arch} {status}", package.name)?;
                    printed = true;
                }
            }
        }
        if !printed {
            writeln!(out)?;
        }
        return Ok(());
    }

    let mut active_targets = vec![false; targets.len()];
    if code.is_some() || !args.show_excluded {
        packages.retain(|package| {
            let mut active = false;
            for &(id, status) in &package.statuses {
                if matches(status) && (code.is_some() || status != "excluded") {
                    active_targets[id] = true;
                    active = true;
                }
            }
            active
        });
    }
    let restrict_targets = active_targets.iter().any(|active| *active);
    let mut active: Vec<usize> = (0..targets.len())
        .filter(|id| !restrict_targets || active_targets[*id])
        .collect();
    active.sort_by_key(|id| {
        let target = &targets[*id];
        (target.repo, target.arch, target.state.as_ref())
    });
    packages.sort_unstable_by_key(|package| package.name);

    if args.csv {
        write!(out, "_")?;
        for &id in &active {
            let Target { repo, arch, state } = &targets[id];
            write!(out, ";{repo}/{arch}/{state}")?;
        }
        writeln!(out)?;
        for package in &packages {
            write!(out, "{}", package.name)?;
            for status in active.iter().filter_map(|id| package.status(*id)) {
                write!(out, ";{status}")?;
            }
            writeln!(out)?;
        }
        return Ok(());
    }

    let mut table = Table {
        lines: Vec::new(),
        unknown: Vec::new(),
    };
    if args.vertical {
        table.vertical(out, &packages, &targets, &active)?;
    } else {
        table.horizontal(out, &packages, &targets, &active)?;
    }
    if !quiet && !packages.is_empty() {
        table.legend(&targets, if args.vertical { &active[..] } else { &[] });
    }
    // Warnings precede the table, even if an unknown code was first seen in its last row.
    for (index, line) in table.lines.iter().enumerate() {
        if index != 0 {
            writeln!(out)?;
        }
        write!(out, "{line}")?;
    }
    writeln!(out)?;
    Ok(())
}

struct Table<'a> {
    lines: Vec<String>,
    unknown: Vec<&'a str>,
}

impl<'a> Table<'a> {
    fn symbol(&mut self, out: &mut impl Write, code: Option<&'a str>) -> Result<char> {
        let Some(code) = code else { return Ok('?') };
        if let Some((_, symbol)) = SYMBOLS.iter().find(|(status, _)| *status == code) {
            return Ok(*symbol);
        }
        if !self.unknown.contains(&code) {
            self.unknown.push(code);
            writeln!(out, "osc: warn: unknown status '{code}'...")?;
            writeln!(
                out,
                "please edit osc/core.py, and extend the buildstatus_symbols dictionary."
            )?;
        }
        Ok('?')
    }

    fn horizontal(
        &mut self,
        out: &mut impl Write,
        packages: &'a [Package<'_>],
        targets: &[Target<'_>],
        active: &[usize],
    ) -> Result<()> {
        use std::fmt::Write as _;

        for group in packages.chunks(PACKAGES_PER_TABLE) {
            for (offset, package) in group.iter().enumerate() {
                self.lines
                    .push(format!("{} {}", " |".repeat(offset), package.name));
            }
            for &id in active {
                let mut line = String::with_capacity(2 + group.len() * 2);
                line.push(' ');
                for package in group {
                    line.push(self.symbol(out, package.status(id))?);
                    line.push(' ');
                }
                let Target { repo, arch, state } = &targets[id];
                write!(line, " {repo} {arch} ({state})")?;
                self.lines.push(line);
            }
            self.lines.push(String::new());
        }
        Ok(())
    }

    fn vertical(
        &mut self,
        out: &mut impl Write,
        packages: &'a [Package<'_>],
        targets: &[Target<'_>],
        active: &[usize],
    ) -> Result<()> {
        use std::fmt::Write as _;

        for (offset, &id) in active.iter().enumerate() {
            let Target { repo, arch, state } = &targets[id];
            self.lines
                .push(format!("{}{repo} {arch} ({state})", "| ".repeat(offset)));
        }
        for package in packages {
            let mut line = String::with_capacity(1 + active.len() * 2 + package.name.len());
            for &id in active {
                line.push(self.symbol(out, package.status(id))?);
                line.push(' ');
            }
            line.push(' ');
            line.push_str(package.name);
            self.lines.push(line);
        }
        let mut numbering = String::new();
        for i in 0..active.len() {
            if i != 0 {
                numbering.push(' ');
            }
            write!(numbering, "{}", i % 10)?;
        }
        self.lines.push(numbering);
        self.lines.push(String::new());
        Ok(())
    }

    fn legend(&mut self, targets: &[Target<'_>], active: &[usize]) {
        self.lines.push(" Legend:".to_owned());
        let start = self.lines.len();
        for (status, symbol) in SYMBOLS
            .iter()
            .copied()
            .filter(|(status, _)| *status != "expansion error")
            .chain(self.unknown.iter().map(|&status| (status, '?')))
        {
            self.lines.push(format!("{symbol:>3} {status:<20}"));
        }
        self.lines
            .push("  ? buildstatus not available (only new packages)".to_owned());
        for (index, &id) in active.iter().enumerate() {
            let Target { repo, arch, state } = &targets[id];
            let line = format!("{} {repo} {arch} ({state})", index % 10);
            if let Some(legend) = self.lines.get_mut(start + index) {
                legend.push_str(&line);
            } else {
                self.lines.push(format!("                        {line}"));
            }
        }
    }
}
