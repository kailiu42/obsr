//! Public behavior of the dsc, PKGBUILD, and APKBUILD parsers beyond upstream parity.

use obsr_buildrecipe::{
    prjconf::read_config,
    recipe::{RecipeError, RecipeParser, RecipeType, apk, arch, deb},
};

#[test]
fn new_types_stay_disabled_until_full_corpus_parity() {
    let config = read_config(b"x86_64", b"");
    for ty in [RecipeType::Dsc, RecipeType::Arch, RecipeType::Apk] {
        assert!(!ty.is_enabled(), "{ty:?}");
        assert!(
            matches!(
                RecipeParser::new(ty, &config),
                Err(RecipeError::Unsupported(rejected)) if rejected == ty
            ),
            "{ty:?}"
        );
    }
}

#[test]
fn oversized_recipes_are_rejected() {
    let config = read_config(b"x86_64", b"");
    let mut input = b"Source: big\n".to_vec();
    input.resize((4 << 20) + 1, b'#');
    for parse in [deb::parse, arch::parse, apk::parse] {
        assert_eq!(parse(&config, &input), Err(RecipeError::ResourceLimit));
    }
}

#[test]
fn exponential_expansion_is_bounded() {
    let config = read_config(b"x86_64", b"");
    let apkbuild = b"x=ab\nwhile [ 1 -eq 1 ]; do\nx=\"$x$x\"\ndone\n";
    assert_eq!(
        apk::parse(&config, apkbuild),
        Err(RecipeError::ResourceLimit)
    );
    let mut pkgbuild = b"x=(aaaaaaaaaaaaaaaa)\n".to_vec();
    for _ in 0..40 {
        pkgbuild.extend_from_slice(b"x+=($x)\n");
    }
    assert_eq!(
        arch::parse(&config, &pkgbuild),
        Err(RecipeError::ResourceLimit)
    );
}

#[test]
fn unterminated_quotes_stay_linear() {
    let config = read_config(b"x86_64", b"");
    let mut input = b"pkgname=open\ndepends=\"start\n".to_vec();
    for _ in 0..200_000 {
        input.extend_from_slice(b"more\n");
    }
    let parsed = apk::parse(&config, &input).expect("an open quote consumes the file");
    assert_eq!(parsed.name, Some("open".into()));
    assert!(parsed.deps.is_empty());
}

#[test]
fn apkbuild_caps_line_visits_and_glob_compilations() {
    let config = read_config(b"x86_64", b"");
    for (budget, input) in [
        (
            "line visits",
            include_bytes!("../oracle/limits/recipe/apk-line-visits/APKBUILD").as_slice(),
        ),
        (
            "glob compilations",
            include_bytes!("../oracle/limits/recipe/apk-glob-compilations/APKBUILD").as_slice(),
        ),
    ] {
        assert_eq!(
            apk::parse(&config, input),
            Err(RecipeError::ResourceLimit),
            "{budget}"
        );
    }
}

#[test]
fn upstream_failures_are_reported_as_malformed() {
    let config = read_config(b"x86_64", b"");
    assert!(matches!(
        arch::parse(&config, b"elif [ -n x ]; then\n"),
        Err(RecipeError::Malformed(_))
    ));
    assert!(matches!(
        apk::parse(&config, b"case \"$CARCH\" in\n[z-a]) x=1 ;;\nesac\n"),
        Err(RecipeError::Malformed(_))
    ));
}

#[test]
fn parsing_is_deterministic_across_threads() {
    let config = read_config(b"x86_64", b"");
    let recipe = include_bytes!("golden/recipe/apkbuild-basic/APKBUILD");
    let expected = apk::parse(&config, recipe).expect("parses");
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| apk::parse(&config, recipe)))
            .collect();
        for handle in handles {
            assert_eq!(handle.join().expect("no panic").as_ref(), Ok(&expected));
        }
    });
}
