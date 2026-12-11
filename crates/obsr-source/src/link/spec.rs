use obsr_filestore::VolumePath;
use obsr_model::types::{PackageName, Rev, SrcMd5};
use obsr_model::xml::link::{CheckInCount, LinkPatch};
use obsr_model::xml::{self, Link};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum TargetRef {
    Latest,
    Number(Rev),
    Tree(SrcMd5),
}

impl TargetRef {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        if value == "latest" {
            return Ok(Self::Latest);
        }
        if value.len() == 32
            && let Ok(srcmd5) = value.parse()
        {
            return Ok(Self::Tree(srcmd5));
        }
        if let Ok(number) = value.parse::<i64>()
            && number >= 0
            && value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Ok(Self::Number(Rev::new(number.cast_unsigned())));
        }
        Err("unsupported link revision".to_owned())
    }
}

pub(crate) fn valid_file(name: &str) -> bool {
    !name.starts_with('.')
        && !name.bytes().any(|byte| byte < 32)
        && VolumePath::validate_content_addressed_name(name).is_ok()
}

pub(crate) fn parse(input: &[u8]) -> Result<Link, String> {
    let xml = str::from_utf8(input).map_err(|_| "_link is bad".to_owned())?;
    let Ok(link) = xml::from_str_strict::<Link>(xml) else {
        return Err("_link is bad".to_owned());
    };
    if link.project.is_none() && link.package.is_none() && link.rev.is_none() {
        return Err("_link is bad: link must contain some target description".to_owned());
    }
    if let Some(package) = &link.package
        && PackageName::try_from(package.as_str()).is_err()
    {
        return Err(format!("link points to illegal package name '{package}'"));
    }
    if let Some(vrev) = &link.vrev
        && !vrev.as_str().bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte >= 128 || b"-+=.,:%{}@#_~^".contains(&byte)
        })
    {
        return Err("_link is bad: illegal characters in vrev".to_owned());
    }

    let count = operations(&link).count();
    for op in operations(&link) {
        match op {
            LinkPatch::Branch => {
                if link.baserev.is_none() {
                    return Err("_link is bad: branch link must have baserev".to_owned());
                }
                if count != 1 {
                    return Err("_link is bad: branch link must not have other patches".to_owned());
                }
            }
            LinkPatch::Apply(patch) | LinkPatch::Delete(patch) => {
                check_patch_name(patch.name.as_str())?;
            }
            LinkPatch::Add(patch) => check_patch_name(patch.name.as_str())?,
            LinkPatch::TopAdd(_) => {}
            _ => return Err("_link is bad: unknown patch type".to_owned()),
        }
    }
    Ok(link)
}

fn check_patch_name(name: &str) -> Result<(), String> {
    if valid_file(name) {
        Ok(())
    } else {
        Err(format!("_link is bad: filename '{name}' is illegal"))
    }
}

pub(crate) fn operations(link: &Link) -> impl Iterator<Item = &LinkPatch> {
    link.patches.iter().flat_map(|group| &group.operations)
}

pub(crate) fn cicount(link: &Link) -> Option<&'static str> {
    link.cicount.map(|mode| match mode {
        CheckInCount::Add => "add",
        CheckInCount::Copy => "copy",
        CheckInCount::Local => "local",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_links_without_silently_discarding_patches() {
        for xml in [
            r#"<link/>"#,
            r#"<link package="pkg:flavor"/>"#,
            r#"<link package="pkg" missingok="false"/>"#,
            r#"<link package="pkg" cicount="mystery"/>"#,
            r#"<link package="pkg"><patches><branch/></patches></link>"#,
            r#"<link package="pkg"><patches><unknown/></patches></link>"#,
            r#"<link package="pkg" baserev="1"><patches><branch>data</branch></patches></link>"#,
            r#"<link package="pkg" baserev="1"><patches><branch/><delete name="a"/></patches></link>"#,
        ] {
            assert!(parse(xml.as_bytes()).is_err(), "accepted {xml}");
        }
        for xml in [
            r#"<link package="_product:media" missingok="true"/>"#,
            r#"<link package="_patchinfo:update" cicount="local"/>"#,
            r#"<link package="pkg" baserev="d41d8cd98f00b204e9800998ecf8427e"><patches><branch/></patches></link>"#,
            r#"<link package="pkg"><patches><topadd>Header: value</topadd></patches></link>"#,
        ] {
            assert!(parse(xml.as_bytes()).is_ok(), "rejected {xml}");
        }
    }
}
