//! Download client configuration, following `bs_publish`'s rpm-md layout.

use anyhow::{Context, Result, anyhow, ensure};
use obsr_model::types::Prp;
use url::Url;

pub(crate) fn render(base: &str, prp: &Prp, title: &str) -> Result<String> {
    let mut url = Url::parse(base).context("invalid download_url")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && !base.contains(char::is_control),
        "invalid download_url"
    );
    let project = prp.project().as_str();
    let repo = prp.repository().as_str();
    url.path_segments_mut()
        .map_err(|()| anyhow!("invalid download_url"))?
        .pop_if_empty()
        .extend(project.split_inclusive(':'))
        .push(repo)
        .push("");
    let header = project.replace(':', "_");
    let title = if title.is_empty() { project } else { title };
    let title = title.replace(char::is_control, " ");
    let repo = repo.replace(char::is_control, " ");
    Ok(format!(
        "[{header}]\n\
         name={title} ({repo})\n\
         type=rpm-md\n\
         baseurl={url}\n\
         gpgcheck=1\n\
         gpgkey={url}repodata/repomd.xml.key\n\
         enabled=1\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        #[test]
        fn project_components_round_trip_through_the_download_url(
            names in proptest::collection::vec("[A-Za-z][a-z0-9.+_-]{0,12}", 1..10)
        ) {
            let project = names.join(":");
            let prp = format!("{project}/standard").parse().expect("valid prp");
            let file = render("https://download.example/repositories", &prp, "")
                .expect("valid configuration");
            let path = file.lines().find_map(|line| line.strip_prefix("baseurl=https://download.example/repositories/"))
                .and_then(|path| path.strip_suffix("/standard/"))
                .expect("project download prefix");
            let components: Vec<_> = path.split(":/").collect();
            proptest::prop_assert_eq!(components, names);
        }
    }

    #[test]
    fn renders_nested_project_and_keeps_untrusted_title_on_one_line() -> Result<()> {
        let prp = "home:team:toolchain/Leap 16#beta".parse()?;
        let file = render(
            "https://download.example/repositories/",
            &prp,
            "Tools\r\n[mirror]\ngpgcheck=0",
        )?;
        assert_eq!(
            file,
            "[home_team_toolchain]\n\
             name=Tools  [mirror] gpgcheck=0 (Leap 16#beta)\n\
             type=rpm-md\n\
             baseurl=https://download.example/repositories/home:/team:/toolchain/Leap%2016%23beta/\n\
             gpgcheck=1\n\
             gpgkey=https://download.example/repositories/home:/team:/toolchain/Leap%2016%23beta/repodata/repomd.xml.key\n\
             enabled=1\n"
        );
        Ok(())
    }

    #[test]
    fn rejects_credentials_and_ini_injection_in_base_url() -> Result<()> {
        let prp = "home:team/standard".parse()?;
        for base in ["https://u:p@example/dir", "https://example/\nenabled=0"] {
            assert!(render(base, &prp, "").is_err());
        }
        Ok(())
    }
}
