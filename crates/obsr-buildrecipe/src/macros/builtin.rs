use bstr::BString;

use super::{Expansion, MacroError, Settings, add_raw_macros, join_spaces, lua};

pub(super) fn is_builtin(name: &[u8]) -> bool {
    matches!(
        name,
        b"expand"
            | b"defined"
            | b"undefined"
            | b"with"
            | b"without"
            | b"bcond"
            | b"bcond_with"
            | b"bcond_without"
            | b"bcond_override_default"
            | b"expr"
            | b"basename"
            | b"dirname"
            | b"shrink"
            | b"suffix"
            | b"load"
            | b"span"
            | b"quote"
            | b"gsub"
            | b"len"
            | b"lower"
            | b"upper"
            | b"rep"
            | b"reverse"
            | b"sub"
    )
}

impl Expansion<'_, '_> {
    pub(super) fn builtin(
        &mut self,
        name: &[u8],
        mut args: Vec<BString>,
        settings: Settings,
    ) -> Result<BString, MacroError> {
        let first = args.first().map_or(b"".as_slice(), |s| s.as_slice());
        let result = match name {
            b"expr" => self.eval(first, None)?.into_bytes(),
            b"basename" => BString::from(first.rsplit(|&b| b == b'/').next().unwrap_or_default()),
            b"dirname" => {
                let part = first
                    .split(|&b| b == b'\n')
                    .find_map(|row| row.iter().rposition(|&b| b == b'/').map(|end| &row[..end]));
                BString::from(part.unwrap_or(first))
            }
            b"suffix" => BString::from(
                first
                    .iter()
                    .rposition(|&b| b == b'.')
                    .map_or(b"".as_slice(), |end| &first[end + 1..]),
            ),
            b"span" => return Ok(args.into_iter().next().unwrap_or_default()),
            b"quote" => {
                if settings.quote {
                    let mut quoted = Vec::new();
                    if args.is_empty() {
                        args.push(BString::default());
                    }
                    for (i, arg) in args.into_iter().enumerate() {
                        if i > 0 {
                            self.append(&mut quoted, b" ")?;
                        }
                        if arg.is_empty() {
                            self.append(&mut quoted, b"\x1f00")?;
                        }
                        for &b in arg.iter() {
                            let text = match b {
                                b' ' => b"\x1f20".as_slice(),
                                b'\t' => b"\x1f09".as_slice(),
                                _ => std::slice::from_ref(&b),
                            };
                            self.append(&mut quoted, text)?;
                        }
                    }
                    quoted.into()
                } else {
                    join_spaces(&args).into()
                }
            }
            b"shrink" => {
                let mut out = Vec::new();
                for word in first
                    .split(|&b| matches!(b, b' ' | b'\t'))
                    .filter(|s| !s.is_empty())
                {
                    if !out.is_empty() {
                        out.push(b' ');
                    }
                    out.extend_from_slice(word);
                }
                out.into()
            }
            b"defined" | b"undefined" => flag(self.defined(first) ^ (name == b"undefined")),
            b"with" | b"without" => {
                flag(self.defined(&key(b"with_", first)) ^ (name == b"without"))
            }
            b"bcond_override_default" => {
                self.table.insert(
                    &key(b"bcond_override_default_", first),
                    None,
                    args.get(1).cloned().unwrap_or_default(),
                );
                BString::default()
            }
            b"bcond" | b"bcond_with" | b"bcond_without" => {
                let default = match name {
                    b"bcond_with" => b"0",
                    b"bcond_without" => b"1",
                    _ => args.get(1).map_or(b"".as_slice(), |s| s.as_slice()),
                };
                let mut override_ = self
                    .lookup(&key(b"bcond_override_default_", first))
                    .map(|def| def.body);
                if let Some(body) = override_.as_ref().filter(|body| body.contains(&b'%')) {
                    override_ = Some(std::sync::Arc::new(self.fragment(body, settings)?));
                }
                let on = override_
                    .as_deref()
                    .map(|v| v.as_slice())
                    .filter(|v| !v.is_empty())
                    .unwrap_or(default);
                let on = !matches!(on, b"" | b"0");
                let enabled = if on {
                    !self.defined(&key(b"_without_", first))
                } else {
                    self.defined(&key(b"_with_", first))
                };
                if enabled {
                    self.table
                        .insert(&key(b"with_", first), None, BString::from(b"1"));
                }
                BString::default()
            }
            b"load" => {
                if let Some(resolver) = self.resolver {
                    if let Some(raw) = resolver.resolve(first) {
                        self.charge_materialized_bytes(raw.len())?;
                        let mut definitions = Vec::new();
                        add_raw_macros(&mut definitions, raw.as_slice());
                        self.table.add_definitions(&definitions);
                    }
                } else {
                    self.warn(MacroError::UnsupportedBuiltin(BString::from(name)));
                }
                BString::default()
            }
            _ => match lua::call(name, &args, &mut self.work.lua_work) {
                Ok(result) => result,
                Err(crate::expr::ExprError::Limit) => return Err(MacroError::ResourceLimit),
                Err(error) => {
                    self.warn(error.into());
                    BString::default()
                }
            },
        };
        Ok(result)
    }
}

fn key(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + suffix.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(suffix);
    key
}

fn flag(on: bool) -> BString {
    BString::from(if on { b"1" } else { b"0" })
}
