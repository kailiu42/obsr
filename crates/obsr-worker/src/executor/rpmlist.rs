//! Render the ordered obs-build package installation manifest.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use obsr_model::xml::BuildInfo;
use obsr_model::xml::buildinfo::BuildDependency;

/// Writes dependency paths in buildinfo order, followed by install flag lists.
pub(super) fn render(info: &BuildInfo, packages: &BTreeMap<String, PathBuf>) -> Result<String> {
    let mut list = String::new();
    let deps = || {
        info.build_dependencies
            .iter()
            .filter(|dep| !is_extra_source(dep))
    };
    for dep in deps() {
        let name = dependency_name(dep)?;
        let path = packages
            .get(name)
            .with_context(|| format!("missing package: {name}"))?;
        ensure!(path.is_absolute(), "package {name} has a relative path");
        let path = path
            .to_str()
            .with_context(|| format!("package {name} has a non-UTF-8 path"))?;
        ensure!(
            !path.contains(['\0', '\r', '\n', '\\']),
            "package {name} has an invalid rpmlist path"
        );
        writeln!(list, "{name} {path}").expect("writing to String cannot fail");
    }
    type InstallFlag = fn(&BuildDependency) -> Option<bool>;
    let directives: [(&str, InstallFlag); 5] = [
        ("preinstall", |dep| dep.preinstall),
        ("vminstall", |dep| dep.vminstall),
        ("runscripts", |dep| dep.runscripts),
        ("noinstall", |dep| dep.noinstall),
        ("installonly", |dep| dep.installonly),
    ];
    for (key, flag) in directives {
        write!(list, "{key}: ").expect("writing to String cannot fail");
        let mut names = deps().filter(|dep| flag(dep) == Some(true));
        if let Some(dep) = names.next() {
            list.push_str(dependency_name(dep)?);
            for dep in names {
                list.push(' ');
                list.push_str(dependency_name(dep)?);
            }
        }
        list.push('\n');
    }
    Ok(list)
}

pub(super) fn is_extra_source(dep: &BuildDependency) -> bool {
    dep.repoarch
        .as_ref()
        .is_some_and(|arch| arch.as_str() == "src")
}

pub(super) fn dependency_name(dep: &BuildDependency) -> Result<&str> {
    let name = dep
        .name
        .as_deref()
        .context("build dependency has no name")?;
    ensure!(
        !name.is_empty()
            && !name.starts_with("__sysroot__")
            && !name.contains(['/', ':', '\\'])
            && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
        "invalid build dependency name {name:?}"
    );
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_rpmlist_uses_resolved_paths_and_buildinfo_order() {
        let mut info = BuildInfo::default();
        let mut zlib = BuildDependency::default();
        zlib.name = Some("zlib".into());
        zlib.preinstall = Some(true);
        zlib.runscripts = Some(true);
        let mut bash = BuildDependency::default();
        bash.name = Some("bash".into());
        bash.preinstall = Some(true);
        bash.vminstall = Some(true);
        bash.installonly = Some(true);
        let mut python = BuildDependency::default();
        python.name = Some("python".into());
        python.noinstall = Some(true);
        let mut source = BuildDependency::default();
        source.name = Some("extra".into());
        source.repoarch = Some("src".parse().unwrap());
        source.preinstall = Some(true);
        let mut product = BuildDependency::default();
        product.name = Some("product".into());
        product.package = Some("product:flavor".parse().unwrap());
        product.notmeta = Some(true);
        product.preinstall = Some(true);
        product.vminstall = Some(true);
        product.runscripts = Some(true);
        product.installonly = Some(true);
        info.build_dependencies = vec![zlib, bash, python, source, product];
        let mut packages: BTreeMap<_, _> = [
            ("bash".into(), "/jobs/0/.pkgs/bash-1.x86_64.rpm".into()),
            (
                "product".into(),
                "/jobs/0/.pkgs/product-2-any.pkg.tar.zst".into(),
            ),
            ("python".into(), "/jobs/0/.pkgs/python_3_amd64.deb".into()),
            ("zlib".into(), "/jobs/0/.pkgs/zlib-2.x86_64.rpm".into()),
        ]
        .into();
        assert_eq!(
            render(&info, &packages).unwrap(),
            include_str!("../../tests/golden/rpmlist.txt")
        );
        packages.remove("product");
        let missing = render(&info, &packages).unwrap_err();
        assert_eq!(missing.to_string(), "missing package: product");
    }

    #[test]
    fn apk_paths_and_install_flags_keep_buildinfo_order() {
        let mut busybox = BuildDependency::default();
        busybox.name = Some("busybox".into());
        busybox.preinstall = Some(true);
        busybox.vminstall = Some(true);
        busybox.runscripts = Some(true);
        let mut apk_tools = BuildDependency::default();
        apk_tools.name = Some("apk-tools".into());
        apk_tools.preinstall = Some(true);
        apk_tools.vminstall = Some(true);
        let mut abuild = BuildDependency::default();
        abuild.name = Some("abuild".into());
        let mut info = BuildInfo::default();
        info.build_dependencies = vec![busybox, apk_tools, abuild];
        let packages = BTreeMap::from([
            (
                "abuild".into(),
                "/jobs/0/.pkgs/2/abuild-3.15.0-r1.apk".into(),
            ),
            (
                "apk-tools".into(),
                "/jobs/0/.pkgs/1/apk-tools-2.14.9-r2.apk".into(),
            ),
            (
                "busybox".into(),
                "/jobs/0/.pkgs/0/busybox-1.37.0-r19.apk".into(),
            ),
        ]);
        assert_eq!(
            render(&info, &packages).expect("ordered APK rpmlist"),
            "busybox /jobs/0/.pkgs/0/busybox-1.37.0-r19.apk\n\
             apk-tools /jobs/0/.pkgs/1/apk-tools-2.14.9-r2.apk\n\
             abuild /jobs/0/.pkgs/2/abuild-3.15.0-r1.apk\n\
             preinstall: busybox apk-tools\n\
             vminstall: busybox apk-tools\n\
             runscripts: busybox\n\
             noinstall: \n\
             installonly: \n"
        );
    }
}
