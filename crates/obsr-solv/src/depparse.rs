use obsr_solv_sys::{DependencyId as DepId, Error, Pool, Relation};

pub(crate) fn parse(pool: &mut Pool, text: &str, rpm: bool) -> Result<DepId, Error> {
    if rpm && text.starts_with('(') {
        if let Some(id) = pool.parse_rich_dependency(text)? {
            return Ok(id);
        }
        return bad_dependency(pool, text);
    }
    if !text.contains('|') {
        return atom(pool, text, rpm);
    }
    // XS evaluates the right operand before evaluating each left operand.
    let mut parts = text.rsplit('|');
    let mut right = atom(pool, parts.next().unwrap_or_default(), rpm)?;
    for left in parts {
        let left = atom(pool, left, rpm)?;
        right = pool.relation(left, right, Relation::Or)?;
    }
    Ok(right)
}

pub(crate) fn bad_dependency(pool: &mut Pool, text: &str) -> Result<DepId, Error> {
    let error = pool.intern("dependency parse error")?;
    let input = pool.intern(text)?;
    pool.relation(error, input, Relation::Error)
}

fn atom(pool: &mut Pool, text: &str, rpm: bool) -> Result<DepId, Error> {
    let text = text.trim_start_matches([' ', '\t']);
    let end = text
        .find(|ch: char| matches!(ch, ' ' | '\t') || (!rpm && matches!(ch, '<' | '=' | '>')))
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
    if end == 0 {
        return Ok(id);
    }
    let (op, version) = rest.split_at(end);
    let op = match (op.contains('<'), op.contains('='), op.contains('>')) {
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
    let version = pool.intern(version)?;
    pool.relation(id, version, op)
}
