use obsr_solv_sys::{DependencyId as DepId, Error, Pool, Relation};

use crate::DistType;

pub(crate) fn parse(pool: &mut Pool, text: &str, dist: DistType) -> Result<DepId, Error> {
    if dist == DistType::Rpm && text.starts_with('(') {
        if let Some(id) = pool.parse_rich_dependency(text)? {
            return Ok(id);
        }
        return bad_dependency(pool, text);
    }
    if !text.contains('|') {
        return atom(pool, text, dist);
    }
    // XS evaluates the right operand before evaluating each left operand.
    let mut parts = text.rsplit('|');
    let mut right = atom(pool, parts.next().unwrap_or_default(), dist)?;
    for left in parts {
        let left = atom(pool, left, dist)?;
        right = pool.relation(left, right, Relation::Or)?;
    }
    Ok(right)
}

pub(crate) fn bad_dependency(pool: &mut Pool, text: &str) -> Result<DepId, Error> {
    let error = pool.intern("dependency parse error")?;
    let input = pool.intern(text)?;
    pool.relation(error, input, Relation::Error)
}

fn atom(pool: &mut Pool, text: &str, dist: DistType) -> Result<DepId, Error> {
    let text = text.trim_start_matches([' ', '\t']);
    let end = text
        .find(|ch| {
            matches!(ch, ' ' | '\t')
                || (dist != DistType::Rpm && matches!(ch, '<' | '=' | '>'))
                || (dist == DistType::Apk && ch == '~')
        })
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    let id = if let Some(name) = name.strip_suffix(":any").filter(|name| !name.is_empty()) {
        let id = pool.intern(name)?;
        pool.relation(id, DepId::ARCH_ANY, Relation::Multiarch)?
    } else {
        pool.intern(name)?
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let end = rest
        .find(|ch| !matches!(ch, '<' | '=' | '>'))
        .unwrap_or(rest.len());
    let (op, version) = rest.split_at(end);
    // libsolv encodes APK fuzzy operators as equality plus a '~'-prefixed EVR.
    let fuzzy = dist == DistType::Apk && version.starts_with('~');
    if op.is_empty() && !fuzzy {
        return Ok(id);
    }
    let op = match (
        op.contains('<'),
        op.contains('=') || fuzzy,
        op.contains('>'),
    ) {
        (true, false, false) => Relation::Less,
        (false, true, false) => Relation::Equal,
        (false, false, true) => Relation::Greater,
        (true, true, false) => Relation::LessEqual,
        (false, true, true) => Relation::GreaterEqual,
        (true, false, true) => Relation::NotEqual,
        (true, true, true) => Relation::AnyVersion,
        (false, false, false) => unreachable!("empty operator handled above"),
    };
    let version = version
        .trim_start_matches([' ', '\t'])
        .split([' ', '\t'])
        .next()
        .unwrap_or_default();
    if dist == DistType::Apk && version == "~" {
        return bad_dependency(pool, text);
    }
    let version = pool.intern(version)?;
    pool.relation(id, version, op)
}
