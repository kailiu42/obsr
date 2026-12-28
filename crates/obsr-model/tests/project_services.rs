use obsr_model::xml::{ProjectServices, Services, ServicesError};

#[test]
fn only_project_definitions_admit_ordered_links() {
    let xml = br#"<services>
        <link project="First"/>
        <service name="set_version" mode="disabled"/>
        <link project="Base&#58;One"></link>
        <link project="First"/>
        <service name="download_files"/>
        <link project="Last"/>
    </services>"#;
    assert!(Services::parse(xml).is_err());
    let parsed = ProjectServices::parse(xml).expect("project definition");
    assert_eq!(parsed.raw(), xml);
    assert!(
        parsed
            .links()
            .iter()
            .map(|l| (l.project.as_str(), l.preceding_steps))
            .eq([("First", 0), ("Base:One", 1), ("First", 1), ("Last", 2)])
    );
    assert!(
        parsed
            .local_plan()
            .steps()
            .iter()
            .map(|s| s.name.as_str())
            .eq(["set_version", "download_files"])
    );
}

#[test]
fn project_links_are_bounded_empty_elements_with_one_project_name() {
    for child in [
        "<link/>",
        "<link project=''/>",
        "<link project='../other'/>",
        "<link project='Base' project='Other'/>",
        "<link project='Base' package='pkg'/>",
        "<link project='Base'>text</link>",
        "<link project='Base'><link project='Other'/></link>",
        "<service name='set_version'><link project='Base'/></service>",
        "<link project='Base'/><service name='obs_scm'/>",
    ] {
        let xml = format!("<services>{child}</services>");
        assert!(ProjectServices::parse(xml.as_bytes()).is_err(), "{child}");
    }
    let links = "<link project='Base'/>".repeat(64);
    let xml = format!("<services>{links}</services>");
    let parsed = ProjectServices::parse(xml.as_bytes()).expect("at link limit");
    assert_eq!(parsed.links().len(), 64);
    assert!(parsed.local_plan().steps().is_empty());
    assert!(Services::parse(xml.as_bytes()).is_err());
    let excess = format!("<services>{links}<link project='Other'/></services>");
    assert_eq!(
        ProjectServices::parse(excess.as_bytes()),
        Err(ServicesError::TooManyLinks)
    );
}

#[test]
fn project_definitions_reject_package_only_steps_with_or_without_links() {
    for step in [
        "<service name='obs_scm' mode='manual'/>",
        "<service name='custom' mode='disabled'/>",
        "<service name='custom' mode='localonly'/>",
        "<service name='tar' mode='buildtime'/>",
        "<service name='recompress' mode='buildtime'><param name='file'>*.tar</param><param name='compression'>zst</param></service>",
    ] {
        let plain = format!("<services>{step}</services>");
        assert!(Services::parse(plain.as_bytes()).is_ok(), "{plain}");
        for link in ["", "<link project='Base'/>"] {
            let xml = format!("<services>{link}{step}</services>");
            assert!(
                matches!(
                    ProjectServices::parse(xml.as_bytes()),
                    Err(ServicesError::Plan(_))
                ),
                "{xml}"
            );
        }
    }
}
