//! Properties of the shared `.dsc` and `debian/control` parser.

use bstr::BString;
use obsr_buildrecipe::{prjconf::read_config, recipe::deb};
use proptest::prelude::*;

use crate::strategies::{deb as model, scaled_config};

const ARCH: &[u8] = b"x86_64";
const PGP_HEADER: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n";
const PGP_TRAILER: &str =
    "\n-----BEGIN PGP SIGNATURE-----\n\ndGVzdA==\n-----END PGP SIGNATURE-----\n";
const SECOND_PARAGRAPH: &str = "\nPackage: binary-package\nSource: ignored\nVersion: 98-3\nBuild-Depends: ignored-dependency\n";

proptest! {
    #![proptest_config(scaled_config(2))]

    /// R1: byte input and generated recipes both parse deterministically.
    #[test]
    fn deb_parse_is_deterministic(input in model::input()) {
        let config = read_config(ARCH, b"");
        let first = deb::parse(&config, &input);
        if let Ok(info) = &first {
            prop_assert!(info.subpacks.is_empty());
        }
        prop_assert_eq!(first, deb::parse(&config, &input));
    }

    /// D2: dependency semantics survive folding, signing, and binary paragraphs.
    #[test]
    fn deb_dependency_round_trip(
        fields in model::dependency_fields(),
        folds in model::folds(),
        profiles in model::profiles(),
    ) {
        let config = format!("Macros:\n%deb_build_profiles {}\n:Macros\n", profiles.join(" "));
        let config = read_config(ARCH, config.as_bytes());
        let plain = fields.render(&[]);
        let folded = fields.render(&folds);
        let signed = format!("{PGP_HEADER}{folded}{PGP_TRAILER}");
        let control = format!("{folded}{SECOND_PARAGRAPH}");

        let expected: Vec<_> = fields.expected(&profiles).into_iter().map(BString::from).collect();
        let parsed = deb::parse(&config, plain.as_bytes())?;
        prop_assert_eq!(&parsed.deps, &expected, "input: {:?}", plain);
        for text in [&folded, &signed, &control] {
            let actual = deb::parse(&config, text.as_bytes())?;
            prop_assert_eq!(&actual, &parsed, "input: {:?}", text);
        }
    }
}

proptest! {
    /// D3: architecture values are projected to sorted, unique OBS names.
    #[test]
    fn deb_architecture_and_version(
        arch in model::architecture(),
        (version, upstream) in model::version(),
    ) {
        let config = format!("Macros:\n%_target_os {}\n:Macros\n", arch.os);
        let config = read_config(ARCH, config.as_bytes());
        let text = format!(
            "Source: deb-model\nArchitecture: {}\nVersion: {version}\n{SECOND_PARAGRAPH}",
            arch.value,
        );
        let parsed = deb::parse(&config, text.as_bytes())?;
        let expected = arch
            .expected
            .map(|aliases| aliases.into_iter().map(BString::from).collect::<Vec<_>>());
        prop_assert_eq!(parsed.exclarch, expected, "input: {:?}", text);
        prop_assert_eq!(parsed.version, Some(BString::from(upstream)), "input: {:?}", text);
        prop_assert!(parsed.subpacks.is_empty());
    }

    /// D3: every OBS alias maps back to the same Debian architecture.
    #[test]
    fn deb_architecture_names_round_trip((debian, aliases) in model::arch_alias()) {
        let mapped = deb::obsarch(debian.as_bytes());
        let expected: Vec<_> = aliases.iter().map(|alias| alias.as_bytes()).collect();
        prop_assert_eq!(&mapped, &expected);
        for obs in mapped {
            prop_assert_eq!(deb::basearch(Some(obs)), debian.as_bytes());
        }
    }
}
