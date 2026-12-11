mod support;

use obsr_model::xml::{
    self, XmlError,
    about::About,
    architecture::Architecture,
    configuration::Configuration,
    directory::{Directory, DirectoryItem},
    link::Link,
    revision::RevisionList,
    status::ApiStatus,
};
use support::{Schema, assert_contract};

const DIRECTORY_XSD: Option<Schema> = Some(Schema::Xsd("directory.xsd"));
const REVISION_LIST_RNG: Option<Schema> = Some(Schema::Rng("revisionlist.rng"));
const LINK_RNG: Option<Schema> = Some(Schema::Rng("link.rng"));
const STATUS_RNG: Option<Schema> = Some(Schema::Rng("status.rng"));
const CONFIGURATION_RNG: Option<Schema> = Some(Schema::Rng("configuration.rng"));

macro_rules! sample {
    ($file:literal) => {
        include_str!(concat!("data/upstream/samples/", $file, ".xml"))
    };
}

#[test]
fn project_and_commit_directories() {
    for input in [
        sample!("directory"),
        sample!("projects"),
        sample!("directory-commit-request"),
        sample!("directory-after-commit"),
    ] {
        assert_contract::<Directory>(input, DIRECTORY_XSD);
    }
}

#[test]
fn directory_samples_outside_xsd() {
    for input in [
        // Both the published example and real backend responses put linkinfo first.
        sample!("directory_filelist"),
        // The cassette additionally supplies @missingok, absent from the XSD.
        sample!("directory-linked"),
        sample!("directory-osc-expanded"),
        // BSXML uses a nested <error> and emits serviceinfo before the file entry.
        sample!("directory-service-failed"),
        // The commitfilelist backend's @error is not declared by the XSD.
        sample!("directory-commit-missing"),
        sample!("directory-commit-missing-sha"),
        // osc persists @skipped in working-copy _files.
        sample!("directory-osc-working-copy"),
    ] {
        assert_contract::<Directory>(input, None);
    }
}

#[test]
fn directory_xsd_order_and_lexical_booleans() {
    assert_contract::<Directory>(
        r#"<directory name="example" count="1" vrev="3.2">
             <entry name="image.iso" size="8589934592" mtime="4294967296"
                    available="1" recommended="false" originproject="Base"/>
             <linkinfo project="Base" package="example" rev="latest" error=""/>
             <serviceinfo code="failed" error="legacy attribute"/>
           </directory>"#,
        DIRECTORY_XSD,
    );
}

#[test]
fn directory_backend_extensions() {
    assert_contract::<Directory>(
        r#"<directory name="_pattern" rev="pattern" srcmd5="pattern"
                      tproject="Base" tpackage="example:flavor" trev="repository"
                      tsrcmd5="upload" lsrcmd5="d41d8cd98f00b204e9800998ecf8427e"
                      xsrcmd5="d41d8cd98f00b204e9800998ecf8427e">
             <linkinfo missingok="true" lastworking="d41d8cd98f00b204e9800998ecf8427e">
               <linked project="Base" package="example:flavor"/>
             </linkinfo>
             <serviceinfo code="failed" lxsrcmd5="d41d8cd98f00b204e9800998ecf8427e">
               <error/>
             </serviceinfo>
             <entry name="pattern.xml" id="source-id" error="unavailable"
                    originproject="Base" originpackage="example:flavor"/>
           </directory>"#,
        None,
    );
}

#[test]
fn revision_history() {
    for input in [
        sample!("revisionlist"),
        sample!("revisionlist-history"),
        r#"<revisionlist>
             <revision rev="42" vrev="4">
               <srcmd5>9ff1ff29790e801f9bf5d085d0d4a56a9128506e</srcmd5>
               <version>unknown</version>
               <time>4294967296</time>
               <user>alice</user>
               <comment/>
               <requestid>21</requestid>
             </revision>
           </revisionlist>"#,
    ] {
        assert_contract::<RevisionList>(input, REVISION_LIST_RNG);
    }
}

#[test]
fn revision_comment_matches_obs_writer_control_escapes() {
    let golden = sample!("revisionlist-control-comment");
    let mut history = xml::from_str::<RevisionList>(golden).expect("OBS history must decode");
    history.revisions[0].comment = Some("first\0\u{b} & &#x1; last\u{7f}".into());
    let serialized = xml::to_string(&history).expect("revision history must encode");
    assert_eq!(serialized, golden);
    assert_contract::<RevisionList>(golden, REVISION_LIST_RNG);
}

#[test]
fn source_link() {
    assert_contract::<Link>(sample!("link"), LINK_RNG);
    assert_contract::<Link>(
        r#"<link package="example" missingok="true" vrev="3.2" baserev="latest">
             <patches>
               <delete name="old.patch"/>
               <topadd># inserted text</topadd>
               <apply name="fix.patch"/>
               <delete name="another.patch"/>
             </patches>
             <patches/>
           </link>"#,
        LINK_RNG,
    );
    // BSVerify supports a second spelling for true that the RNG omits.
    assert_contract::<Link>(r#"<link package="example" missingok="1"/>"#, None);
}

#[test]
fn operation_status() {
    for input in [sample!("status"), sample!("status_ok")] {
        assert_contract::<ApiStatus>(input, STATUS_RNG);
    }
    assert_contract::<ApiStatus>(
        r#"<status code="uncaught_exception" origin="backend">
             <summary>Unexpected error</summary>
             <exception>
               <type>RuntimeError</type>
               <message>Unexpected response</message>
               <backtrace>
                 <line>controller.rb:31</line>
                 <line>server.rb:18</line>
               </backtrace>
             </exception>
             <data name="targetproject">example:project</data>
             <details/>
             <data name="id">42</data>
           </status>"#,
        None,
    );
}

#[test]
fn server_about_and_architecture() {
    assert_contract::<About>(sample!("about"), Some(Schema::Xsd("about.xsd")));
    assert_contract::<Architecture>(
        sample!("architecture"),
        Some(Schema::Rng("architecture.rng")),
    );
}

#[test]
fn instance_configuration() {
    assert_contract::<Configuration>(sample!("configuration"), CONFIGURATION_RNG);
    assert_contract::<Configuration>(
        r#"<configuration>
             <title>Example OBS</title>
             <description/>
             <anonymous>on</anonymous>
             <change_password>off</change_password>
             <disallow_group_creation>on</disallow_group_creation>
             <allow_user_to_create_home_project>off</allow_user_to_create_home_project>
             <default_access_disabled>on</default_access_disabled>
             <registration>confirmation</registration>
             <default_tracker>example</default_tracker>
             <download_url>https://packages.example.test</download_url>
             <obs_url>https://build.example.test</obs_url>
             <api_url>https://api.example.test</api_url>
             <http_proxy>https://proxy.example.test</http_proxy>
             <no_proxy>.example.test,localhost</no_proxy>
             <name>example</name>
             <download_on_demand>off</download_on_demand>
             <enforce_project_keys>on</enforce_project_keys>
             <cleanup_empty_projects>on</cleanup_empty_projects>
             <disable_publish_for_branches>off</disable_publish_for_branches>
             <ymp_url>https://install.example.test</ymp_url>
             <bugzilla_url>https://bugs.example.test</bugzilla_url>
             <tos_url>https://example.test/terms</tos_url>
             <admin_email>admin@example.test</admin_email>
             <theme>default</theme>
             <cleanup_after_days>30</cleanup_after_days>
             <gravatar>off</gravatar>
             <hide_private_options>on</hide_private_options>
             <unlisted_projects_filter>^home:.+</unlisted_projects_filter>
             <unlisted_projects_filter_description>Home projects</unlisted_projects_filter_description>
             <code_of_conduct>Be kind.</code_of_conduct>
             <schedulers><arch>i586</arch><arch>x86_64</arch></schedulers>
           </configuration>"#,
        CONFIGURATION_RNG,
    );
    assert_contract::<Configuration>(
        r#"<configuration>
             <title>Example OBS</title>
             <description>Backend options</description>
             <multiaction_notify_support>on</multiaction_notify_support>
             <errbit_url>https://errors.example.test</errbit_url>
             <schedulers/>
           </configuration>"#,
        None,
    );
}

#[test]
fn directory_unknown_elements_are_only_ignored_in_loose_mode() {
    let input = r#"<directory>
                      <entry name="first"/>
                      <future revision="1"><nested/></future>
                      <entry name="last"/>
                    </directory>"#;
    let parsed = xml::from_str::<Directory>(input).expect("loose parsing must skip future fields");
    assert!(
        matches!(&parsed.items[..], [DirectoryItem::Entry(first), DirectoryItem::Entry(last)]
            if first.name.as_deref() == Some("first") && last.name.as_deref() == Some("last")),
        "skipping an unknown subtree must preserve the surrounding entries"
    );
    assert!(
        matches!(
            xml::from_str_strict::<Directory>(input),
            Err(XmlError::Unsupported { .. })
        ),
        "strict parsing must reject the future subtree"
    );
}
