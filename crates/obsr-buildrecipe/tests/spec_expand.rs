use bstr::BString;
use obsr_buildrecipe::{
    expand::{BuildEnv, BuildExpander, ExpandRequest, IntrepoOptions, MemRepo},
    prjconf::read_config,
    recipe::RecipeContext,
    spec::{SpecOptions, SpecParser},
};

#[test]
fn spec_ignores_allow_missing_transitive_dependencies() {
    let config = read_config(b"x86_64", b"Type: spec\nIgnore: project-only\n");
    let repo = MemRepo::parse(
        b"P:tool.noarch-0/0/0: tool\nR:tool.noarch-0/0/0: optional obsolete project-only\n",
        IntrepoOptions::default(),
    );
    let recipe = SpecParser::new(&config)
        .parse(
            b"Name: consumer\nBuildRequires: tool\n#!BuildIgnore: optional\nBuildConflicts: obsolete\n",
            &RecipeContext::default(),
            SpecOptions::obs_build(),
        )
        .expect("parse build dependency directives");
    let request = ExpandRequest::from_args(&recipe.deps);
    let result = BuildEnv::new(&config, BuildExpander::new(&config, &repo))
        .get_build(&recipe.subpacks, &request)
        .expect("spec and project ignores should suppress the missing transitive requirements");
    assert_eq!(result.packages, [BString::from("tool")]);
}

#[test]
fn spec_conflicts_eliminate_a_rich_dependency_alternative() {
    let config = read_config(b"x86_64", b"Type: spec\n");
    let repo = MemRepo::parse(
        b"P:legacy.noarch-0/0/0: legacy\nP:modern.noarch-0/0/0: modern\n",
        IntrepoOptions::default(),
    );
    let recipe = SpecParser::new(&config)
        .parse(
            b"Name: consumer\nBuildRequires: (legacy or modern)\nBuildConflicts: legacy\n",
            &RecipeContext::default(),
            SpecOptions::obs_backend(),
        )
        .expect("parse rich build requirement and build conflict");
    let request = ExpandRequest::from_args(&recipe.deps);
    let result = BuildEnv::new(&config, BuildExpander::new(&config, &repo))
        .get_build(&recipe.subpacks, &request)
        .expect("the build conflict should leave a single rich dependency provider");
    assert_eq!(result.packages, [BString::from("modern")]);
}
