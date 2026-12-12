use super::*;

#[test]
fn project_canonical_xml() {
    let input = br#"<project kind="maintenance">
  <description>Packages &amp; fixes</description>
  <title>Release</title>
  <repository name="alpha"/>
  <repository name="zeta" rebuild="direct" block="local" linkedbuild="all">
    <hostsystem repository="standard" project="Host"/>
    <path project="Base" repository="second"/>
    <arch>x86_64</arch>
    <path project="Base" repository="first"/>
    <arch>aarch64</arch>
  </repository>
  <person role="maintainer" userid="alice"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="bugowner"/>
  <group groupid="team" role="reviewer"/>
  <group groupid="zoe" role="reader"/>
  <group groupid="core" role="reader"/>
  <url>https://example.test/release</url>
  <devel project="Development"/>
  <link project="Parents" vrevmode="extend"/>
  <link project="Fallback"/>
  <access><disable/></access>
  <sourceaccess><disable/></sourceaccess>
  <useforbuild><enable/></useforbuild>
  <debuginfo><enable/></debuginfo>
  <publish><disable/></publish>
  <binarydownload><disable/></binarydownload>
  <build><enable arch="x86_64" repository="zeta"/><disable arch="aarch64"/></build>
  <lock><enable/></lock>
</project>"#;
    // Canonical element and attribute order follows upstream _project.xml.builder,
    // HasRelationships#render_relationships, FlagHelper.render, and Flag#to_xml.
    let expected = r#"<project name="home:alice:Release" kind="maintenance">
  <title>Release</title>
  <description>Packages &amp; fixes</description>
  <link project="Parents" vrevmode="extend"/>
  <link project="Fallback"/>
  <url>https://example.test/release</url>
  <devel project="Development"/>
  <person userid="alice" role="bugowner"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="maintainer"/>
  <group groupid="core" role="reader"/>
  <group groupid="zoe" role="reader"/>
  <group groupid="team" role="reviewer"/>
  <lock>
    <enable/>
  </lock>
  <build>
    <enable arch="x86_64" repository="zeta"/>
    <disable arch="aarch64"/>
  </build>
  <publish>
    <disable/>
  </publish>
  <debuginfo>
    <enable/>
  </debuginfo>
  <useforbuild>
    <enable/>
  </useforbuild>
  <binarydownload>
    <disable/>
  </binarydownload>
  <sourceaccess>
    <disable/>
  </sourceaccess>
  <access>
    <disable/>
  </access>
  <repository name="zeta" rebuild="direct" block="local" linkedbuild="all">
    <path project="Base" repository="second"/>
    <path project="Base" repository="first"/>
    <hostsystem project="Host" repository="standard"/>
    <arch>x86_64</arch>
    <arch>aarch64</arch>
  </repository>
  <repository name="alpha"/>
</project>
"#;
    let project = "home:alice:Release".parse().unwrap();
    let spec = spec::project(parse_xml(input).unwrap()).unwrap();
    assert_eq!(render::project(&project, &spec).unwrap(), expected);
}

#[test]
fn package_canonical_xml() {
    let input = br#"<package>
  <devel project="Devel"/>
  <url>https://example.test/widget</url>
  <bcntsynctag>widget-src</bcntsynctag>
  <description>Includes &lt;plugins&gt;</description>
  <person userid="alice" role="maintainer"/>
  <person userid="bob" role="bugowner"/>
  <group groupid="beta" role="maintainer"/>
  <group groupid="alpha" role="maintainer"/>
  <releasename>widget2</releasename>
  <sourceaccess><disable/></sourceaccess>
  <publish/>
  <build><enable/></build>
  <title>Widget</title>
</package>"#;
    let expected = r#"<package name="widget" project="home:alice">
  <title>Widget</title>
  <description>Includes &lt;plugins&gt;</description>
  <releasename>widget2</releasename>
  <devel project="Devel" package="widget"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="maintainer"/>
  <group groupid="alpha" role="maintainer"/>
  <group groupid="beta" role="maintainer"/>
  <build>
    <enable/>
  </build>
  <sourceaccess>
    <disable/>
  </sourceaccess>
  <url>https://example.test/widget</url>
  <bcntsynctag>widget-src</bcntsynctag>
</package>
"#;
    let project = "home:alice".parse().unwrap();
    let package = "widget".parse().unwrap();
    let spec = spec::package(&project, &package, parse_xml(input).unwrap()).unwrap();
    assert_eq!(
        render::package(&project, &package, &spec).unwrap(),
        expected
    );
}
