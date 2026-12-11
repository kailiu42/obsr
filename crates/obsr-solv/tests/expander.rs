use obsr_solv::expander::{ExpandProblem, ExpandRequest, Expander, ExpanderConfig};
use obsr_solv::{BinaryInfo, DistType, Pool, RepoOrder};

// The translated cases retain testlib.pm's sorted comparison. Separate tests below
// assert the public API's actual output order and request-scoped behavior.
fn case(repo: &str, config: &str, args: &[&str], expected: Result<&[&str], &[&str]>) {
    let (mut pool, config) = fixture(repo, config);
    let expander = Expander::new(&mut pool, &config);
    let result = expander.expand(&mut pool, &ExpandRequest::from_args(args));
    match (result, expected) {
        (Ok(mut result), Ok(expected)) => {
            result.packages.sort_unstable();
            assert_eq!(result.packages, expected, "job {args:?}");
        }
        (Err(problems), Err(expected)) => {
            let mut problems: Vec<_> = problems.iter().map(ToString::to_string).collect();
            problems.sort_unstable();
            assert_eq!(problems, expected, "job {args:?}");
        }
        (result, expected) => panic!("job {args:?}: wanted {expected:?}, got {result:?}"),
    }
}

fn fixture(repo: &str, config: &str) -> (Pool, ExpanderConfig) {
    let mut pool = Pool::new();
    let mut settings = ExpanderConfig::default();
    for line in config.lines() {
        let mut tokens = line.split_ascii_whitespace();
        match tokens.next().map(str::to_ascii_lowercase).as_deref() {
            Some("binarytype:") => {
                assert_eq!(tokens.next(), Some("deb"));
                pool.set_disttype(DistType::Deb);
            }
            Some("prefer:") => settings.prefer.extend(tokens.map(str::to_owned)),
            Some("ignore:") => settings.ignore.extend(tokens.map(str::to_owned)),
            Some("conflict:") => settings.conflict.extend(tokens.map(str::to_owned)),
            Some("fileprovides:") => {
                let name = tokens.next().expect("a file name");
                settings
                    .fileprovides
                    .insert(name.to_owned(), tokens.map(str::to_owned).collect());
            }
            Some("expandflags:") => {
                for flag in tokens {
                    match flag {
                        "dorecommends" => settings.do_recommends = true,
                        "dosupplements" => settings.do_supplements = true,
                        "keepfilerequires" => settings.keep_file_requires = true,
                        _ => panic!("unknown fixture flag {flag}"),
                    }
                }
            }
            None => {}
            _ => panic!("unknown fixture setting {line}"),
        }
    }
    pool.repo_from_data("fixture", &packages(repo))
        .expect("load fixture repository");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index fixture repository");
    (pool, settings)
}

fn packages(repo: &str) -> Vec<BinaryInfo> {
    let mut packages = Vec::new();
    for line in repo.lines().filter(|line| !line.is_empty()) {
        let (kind, data) = line.split_once(": ").expect("tagged fixture line");
        if kind == "P" {
            let mut fields = data.split_ascii_whitespace();
            let name = fields.next().expect("package name").to_owned();
            assert_eq!(fields.next(), Some("="));
            let evr = fields.next().expect("package version");
            let (version, release) = evr.split_once('-').expect("package release");
            packages.push(BinaryInfo {
                name,
                version: version.to_owned(),
                release: Some(release.to_owned()),
                provides: dependencies(data),
                ..BinaryInfo::default()
            });
            continue;
        }
        let package = packages
            .last_mut()
            .expect("package before its dependencies");
        match kind {
            "R" => package.requires = dependencies(data),
            "C" => package.conflicts = dependencies(data),
            "O" => package.obsoletes = dependencies(data),
            "r" => package.recommends = dependencies(data),
            "s" => package.supplements = dependencies(data),
            "M" => package.multiarch = Some(data.to_owned()),
            _ => panic!("unknown fixture dependency kind {kind}"),
        }
    }
    packages
}

fn dependencies(data: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut words = data.split_ascii_whitespace().peekable();
    while let Some(first) = words.next() {
        let mut dep = first.to_owned();
        if first.starts_with('(') {
            let mut depth = paren_depth(first);
            while depth > 0 {
                let word = words.next().expect("balanced rich dependency fixture");
                depth += paren_depth(word);
                dep.push(' ');
                dep.push_str(word);
            }
            dep = dep
                .replace(" if ", " <IF> ")
                .replace(" else ", " <ELSE> ")
                .replace(" unless ", " <UNLESS> ")
                .replace(" and ", " & ")
                .replace(" or ", " | ");
        } else {
            while words
                .peek()
                .is_some_and(|word| word.starts_with(['(', '<', '=', '>', '|']))
            {
                let op = words.next().expect("dependency operator");
                let rhs = words.next().expect("dependency operand");
                dep.push(' ');
                dep.push_str(op.trim_start_matches('('));
                dep.push(' ');
                dep.push_str(rhs.trim_end_matches(')'));
            }
        }
        deps.push(dep);
    }
    deps
}

fn paren_depth(s: &str) -> i32 {
    s.bytes()
        .map(|byte| match byte {
            b'(' => 1,
            b')' => -1,
            _ => 0,
        })
        .sum()
}

// Perl-BSSolv t/conflicts.t
#[test]
fn conflicts() {
    let repo = "
P: a = 1-1
R: p
P: b = 1-1 p
P: c = 1-1 p
P: d = 1-1
C: b
P: e = 1-1
C: c
P: f = 1-1
C: p
P: g = 1-1
C: b c
P: h = 1-1
R: f
P: i = 1-1
P: j = 1-1
P: k = 1-1
R: j
P: l = 1-1
R: b d
P: m = 1-1
C: m
P: x = 1-1
P: y = 1-1
R: x
P: z = 1-1 z1
P: z2 = 1-1 z
P: z3 = 1-1
P: z4 = 1-1 z3
";
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["a"],
        Err(&["have choice for p needed by a: b c"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["a", "d"],
        Ok(&["a", "c", "d"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["a", "e"],
        Ok(&["a", "b", "e"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["a", "d", "e"],
        Err(&[
            "(provider b is in conflict with d)",
            "(provider c is in conflict with e)",
            "conflict for providers of p needed by a",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["a", "f"],
        Err(&[
            "(provider b is in conflict with f)",
            "(provider c is in conflict with f)",
            "conflict for providers of p needed by a",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["b", "f"],
        Err(&["f conflicts with b"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["b", "h"],
        Err(&[
            "(provider f conflicts with b)",
            "conflict for providers of f needed by h",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["i", "!i"],
        Err(&["i is in conflict"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["k", "!j"],
        Err(&[
            "(provider j is in conflict)",
            "conflict for providers of j needed by k",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["i", "j"],
        Err(&["i conflicts with j", "j conflicts with i"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["i", "k"],
        Err(&[
            "(provider j is in conflict with i)",
            "conflict for providers of j needed by k",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["l"],
        Err(&["d conflicts with b"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["m"],
        Ok(&["m"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["x"],
        Err(&["x is in conflict"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["y"],
        Err(&[
            "(provider x is in conflict)",
            "conflict for providers of x needed by y",
        ]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["z", "!z1"],
        Ok(&["z2"]),
    );
    case(
        repo,
        "Conflict: i:j\nConflict: x\nConflict: z3",
        &["z3"],
        Ok(&["z4"]),
    );
}

// Perl-BSSolv t/determinism.t
#[test]
fn determinism() {
    let repo = "
P: a = 1-1
R: b c
P: b1 = 1-1 b
C: c1
P: b2 = 1-1 b
P: c1 = 1-1 c
P: c2 = 1-1 c
";
    case(
        repo,
        "Prefer: b1 c1",
        &["a"],
        Err(&["b1 conflicts with c1"]),
    );
}

// Perl-BSSolv t/filerequires.t
#[test]
fn filerequires() {
    let repo = "
P: a = 1-1
R: b
P: b = 1-1
R: /file
s: e
P: c = 1-1
P: d = 1-1
r: b
P: e = 1-1
";
    case(repo, "", &["a"], Ok(&["a", "b"]));
    case(repo, "FileProvides: /file c", &["a"], Ok(&["a", "b", "c"]));
    case(
        repo,
        "ExpandFlags: keepfilerequires",
        &["a"],
        Err(&["nothing provides /file needed by b"]),
    );
    case(
        repo,
        "ExpandFlags: keepfilerequires\nFileProvides: /file c",
        &["a"],
        Ok(&["a", "b", "c"]),
    );
    case(repo, "ExpandFlags: dorecommends", &["d"], Ok(&["b", "d"]));
    case(
        repo,
        "ExpandFlags: dorecommends\nFileProvides: /file c",
        &["d"],
        Ok(&["b", "c", "d"]),
    );
    case(
        repo,
        "ExpandFlags: dorecommends keepfilerequires",
        &["d"],
        Err(&["nothing provides /file needed by b"]),
    );
    case(
        repo,
        "ExpandFlags: dorecommends keepfilerequires\nFileProvides: /file c",
        &["d"],
        Ok(&["b", "c", "d"]),
    );
    case(repo, "ExpandFlags: dosupplements", &["e"], Ok(&["b", "e"]));
    case(
        repo,
        "ExpandFlags: dosupplements\nFileProvides: /file c",
        &["e"],
        Ok(&["b", "c", "e"]),
    );
    case(
        repo,
        "ExpandFlags: dosupplements keepfilerequires",
        &["e"],
        Err(&["nothing provides /file needed by b"]),
    );
    case(
        repo,
        "ExpandFlags: dosupplements keepfilerequires\nFileProvides: /file c",
        &["e"],
        Ok(&["b", "c", "e"]),
    );
}

// Perl-BSSolv t/obsoletes.t
#[test]
fn obsoletes() {
    let repo = "
P: a = 1-1
R: p
P: b = 1-1 p
P: c = 1-1 p
P: d = 1-1
O: b
P: e = 1-1
O: c
P: f = 1-1
O: p
P: g = 1-1
O: b c
P: h = 1-1
R: b d
";
    case(
        repo,
        "",
        &["a"],
        Err(&["have choice for p needed by a: b c"]),
    );
    case(repo, "", &["a", "d"], Ok(&["a", "c", "d"]));
    case(repo, "", &["a", "e"], Ok(&["a", "b", "e"]));
    case(
        repo,
        "",
        &["a", "d", "e"],
        Err(&[
            "(provider b is obsoleted by d)",
            "(provider c is obsoleted by e)",
            "conflict for providers of p needed by a",
        ]),
    );
    case(
        repo,
        "",
        &["a", "f"],
        Err(&["have choice for p needed by a: b c"]),
    );
    case(repo, "", &["b", "d"], Err(&["d obsoletes b"]));
    case(repo, "", &["h"], Err(&["d obsoletes b"]));
    case(
        repo,
        "",
        &["h", "d"],
        Err(&[
            "(provider b is obsoleted by d)",
            "conflict for providers of b needed by h",
        ]),
    );
    case(
        repo,
        "",
        &["h", "b"],
        Err(&[
            "(provider d obsoletes b)",
            "conflict for providers of d needed by h",
        ]),
    );
}

// Perl-BSSolv t/ordep.t
#[test]
fn ordep() {
    let repo = "
P: a = 1-1
R: x | y
P: b = 1-1
R: d | e
P: c = 1-1
R: d | f
P: d = 1-1
P: e = 1-1
P: f = 1-1
P: g = 1-1
R: x | e | d
";
    case(
        repo,
        "Binarytype: deb\nPrefer: f\n",
        &["a"],
        Err(&["nothing provides x | y needed by a"]),
    );
    case(
        repo,
        "Binarytype: deb\nPrefer: f\n",
        &["b"],
        Ok(&["b", "d"]),
    );
    case(
        repo,
        "Binarytype: deb\nPrefer: f\n",
        &["c"],
        Ok(&["c", "f"]),
    );
    case(
        repo,
        "Binarytype: deb\nPrefer: f\n",
        &["g"],
        Ok(&["e", "g"]),
    );
}

// Perl-BSSolv t/recommends.t
#[test]
fn recommends() {
    let repo = "
P: a = 1-1
r: b
P: a1 = 1-1
r: p
P: a2 = 1-1
r: (b or c)
P: a3 = 1-1
r: (b if c)
P: b = 1-1 p
P: c = 1-1 p
";
    case(repo, "Expandflags: dorecommends", &["a"], Ok(&["a", "b"]));
    case(
        repo,
        "Expandflags: dorecommends",
        &["a1"],
        Err(&["have choice for p needed by a1: b c"]),
    );
    case(
        repo,
        "Expandflags: dorecommends",
        &["a2"],
        Err(&["have choice for (b or c) needed by a2: b c"]),
    );
    case(repo, "Expandflags: dorecommends", &["a3"], Ok(&["a3"]));
    case(
        repo,
        "Expandflags: dorecommends",
        &["a3", "c"],
        Ok(&["a3", "b", "c"]),
    );
}

// Perl-BSSolv t/recommendsforchoices.t
#[test]
fn recommendsforchoices() {
    let repo = "
P: a = 1-1
R: p
P: b = 1-1 p
P: c = 1-1 p
P: d = 1-1
r: b
P: e = 1-1
r: c
";
    case(
        repo,
        "",
        &["a"],
        Err(&["have choice for p needed by a: b c"]),
    );
    case(repo, "", &["a", "d"], Ok(&["a", "b", "d"]));
    case(repo, "", &["a", "e"], Ok(&["a", "c", "e"]));
    case(
        repo,
        "",
        &["a", "d", "e"],
        Err(&["have choice for p needed by a: b c"]),
    );
}

// Perl-BSSolv t/requires.t
#[test]
fn requires() {
    let repo = "
P: a = 1-1
R: b
P: b = 1-1
P: c = 1-1
R: p
P: d = 1-1 p
P: e = 1-1 p
P: f = 1-1
R: n
P: ign2 = 1-1
R: ign1
P: ign3 = 1-1
R: ign4
P: ign5 = 1-1 ign4
P: ign6 = 1-1
R: ign7
P: ign8 = 1-1
R: ign7
P: g = 1-1 h
P: h = 1-1
";
    case(repo, "Ignore: ign1 ign5 ign6:ign7", &[], Ok(&[]));
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["n"],
        Err(&["nothing provides n"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["f"],
        Err(&["nothing provides n needed by f"]),
    );
    case(repo, "Ignore: ign1 ign5 ign6:ign7", &["a"], Ok(&["a", "b"]));
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["c"],
        Err(&["have choice for p needed by c: d e"]),
    );
    case(repo, "Prefer: d", &["c"], Ok(&["c", "d"]));
    case(repo, "Prefer: -d", &["c"], Ok(&["c", "e"]));
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign1"],
        Err(&["nothing provides ign1"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign2"],
        Ok(&["ign2"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign3"],
        Ok(&["ign3"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign6"],
        Ok(&["ign6"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign8"],
        Err(&["nothing provides ign7 needed by ign8"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign2", "-ign2"],
        Ok(&["ign2"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign8", "-ign7"],
        Ok(&["ign8"]),
    );
    case(repo, "Prefer: d", &["ign5", "-ign5"], Ok(&["ign5"]));
    case(repo, "Prefer: d", &["ign4", "-ign5"], Ok(&["ign5"]));
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign5"],
        Ok(&["ign5"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["ign4"],
        Ok(&["ign5"]),
    );
    case(repo, "Ignore: ign1 ign5 ign6:ign7", &["h"], Ok(&["h"]));
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["--directdepsend--", "h"],
        Err(&["have choice for h: g h"]),
    );
    case(
        repo,
        "Ignore: ign1 ign5 ign6:ign7",
        &["g = 2"],
        Err(&["(got version 1-1)", "nothing provides g = 2"]),
    );
}

// Perl-BSSolv t/richdeps.t
#[test]
fn richdeps() {
    let repo = "
P: a = 1-1
R: (b if c) d
P: b = 1-1
P: c = 1-1
P: d = 1-1
R: c
P: n1 = 1-1
R: n
P: n2 = 1-1
C: d
P: i = 1-1
P: j = 1-1
R: k
P: k = 1-1
C: (i and j)
P: lr = 1-1
R: (b if b)
P: lc1 = 1-1
C: (b if b)
P: lc2 = 1-1
C: (n if n)
P: m = 1-1
C: (b and (n if b))
P: cx = 1-1
C: (b and cx and d)
P: ign1 = 1-1
R: (ign and b)
P: ign2 = 1-1
R: (ign or b)
P: ign3 = 1-1
R: (b if ign)
P: ign4 = 1-1
R: (ign if b)
P: bad1 = 1-1
R: (n foo m)
P: bad2 = 1-1
C: (n foo m)
P: sc = 1-1
C: (a or sc) (n or sc)
P: ifelse = 1-1
R: (b if i else c)
P: unless = 1-1
C: (b unless i)
P: unlesselse = 1-1
C: (b unless i else c)
P: wa = 1-1 wx
P: wb = 1-1 wx wy
P: wc = 1-1 wy
P: foo = 1-1
P: bar = 1-1
R: (baz if foo)
";
    case(
        repo,
        "Ignore: ign",
        &["()"],
        Err(&["cannot parse dependency ()"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(n and )"],
        Err(&["cannot parse dependency (n and )"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(n foo m)"],
        Err(&["cannot parse dependency (n foo m)"]),
    );
    case(repo, "Ignore: ign", &["n"], Err(&["nothing provides n"]));
    case(
        repo,
        "Ignore: ign",
        &["(n or o)"],
        Err(&["nothing provides (n or o)"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(n and o)"],
        Err(&["nothing provides (n and o)"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["n1"],
        Err(&["nothing provides n needed by n1"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(n2 and d)"],
        Err(&["n2 conflicts with d"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(n2 or d)"],
        Err(&["have choice for (n2 or d): d n2"]),
    );
    case(repo, "Ignore: ign", &["a"], Ok(&["a", "b", "c", "d"]));
    case(
        repo,
        "Ignore: ign",
        &["i", "j"],
        Err(&[
            "(provider k conflicts with i)",
            "(provider k conflicts with j)",
            "conflict for providers of k needed by j",
        ]),
    );
    case(repo, "Ignore: ign", &["(b if b)"], Ok(&[]));
    case(repo, "Ignore: ign", &["(n if n)"], Ok(&[]));
    case(repo, "Ignore: ign", &["lr"], Ok(&["lr"]));
    case(
        repo,
        "Ignore: ign",
        &["lc1"],
        Err(&[
            "(provider b is in conflict with lc1)",
            "conflict for providers of (b if b) needed by lc1",
        ]),
    );
    case(
        repo,
        "Ignore: ign",
        &["lc2"],
        Err(&["lc2 conflicts with always true (n if n)"]),
    );
    case(repo, "Ignore: ign", &["m"], Ok(&["m"]));
    case(
        repo,
        "Ignore: ign",
        &["b", "c", "d", "!(b and c and d)"],
        Err(&["conflicts with b", "conflicts with c", "conflicts with d"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["!(n if n)"],
        Err(&["conflict with always true (n if n)"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["b", "cx", "d"],
        Err(&["cx conflicts with b", "cx conflicts with d"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["ign"],
        Err(&["nothing provides ign"]),
    );
    case(repo, "Ignore: ign", &["ign1"], Ok(&["b", "ign1"]));
    case(repo, "Ignore: ign", &["ign2"], Ok(&["ign2"]));
    case(repo, "Ignore: ign", &["ign3"], Ok(&["ign3"]));
    case(repo, "Ignore: ign", &["b", "ign4"], Ok(&["b", "ign4"]));
    case(
        repo,
        "Ignore: ign",
        &["(ign and b)"],
        Err(&["nothing provides (ign and b)"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["bad1"],
        Err(&["cannot parse dependency (n foo m) from bad1"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["bad2"],
        Err(&["cannot parse dependency (n foo m) from bad2"]),
    );
    case(repo, "Ignore: ign", &["sc", "b"], Ok(&["b", "sc"]));
    case(
        repo,
        "Ignore: ign",
        &["ifelse"],
        Err(&["have choice for (b if i else c) needed by ifelse: c i"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["ifelse", "i"],
        Ok(&["b", "i", "ifelse"]),
    );
    case(repo, "Ignore: ign", &["ifelse", "c"], Ok(&["c", "ifelse"]));
    case(
        repo,
        "Ignore: ign",
        &["unless", "b"],
        Ok(&["b", "i", "unless"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["unless", "b", "!i"],
        Err(&[
            "(provider i is in conflict)",
            "conflict for providers of (b unless i) needed by unless",
        ]),
    );
    case(
        repo,
        "Ignore: ign",
        &["unlesselse", "b", "c"],
        Err(&[
            "(provider i is in conflict with unlesselse)",
            "conflict for providers of (b unless i else c) needed by unlesselse",
        ]),
    );
    case(
        repo,
        "Ignore: ign",
        &["unlesselse", "b"],
        Ok(&["b", "i", "unlesselse"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["unlesselse", "c"],
        Ok(&["c", "unlesselse"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(wx and wy)"],
        Err(&[
            "have choice for (wx and wy): wa wb",
            "have choice for (wx and wy): wb wc",
        ]),
    );
    case(repo, "Ignore: ign", &["(wx with wy)"], Ok(&["wb"]));
    case(repo, "Ignore: ign", &["(wx without wy)"], Ok(&["wa"]));
    case(repo, "Ignore: ign", &["(wy without wx)"], Ok(&["wc"]));
    case(repo, "Ignore: ign", &["(wa with wa)"], Ok(&["wa"]));
    case(
        repo,
        "Ignore: ign",
        &["(wa with nnn)"],
        Err(&["nothing provides (wa with nnn)"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["(wa without wa)"],
        Err(&["nothing provides (wa without wa)"]),
    );
    case(repo, "Ignore: ign", &["(wa without nnn)"], Ok(&["wa"]));
    case(
        repo,
        "Ignore: ign",
        &["foo", "bar"],
        Err(&["nothing provides (baz if foo) needed by bar"]),
    );
    case(
        repo,
        "Ignore: ign",
        &["bar", "--directdepsend--", "foo"],
        Err(&[
            "(provider foo conflicts with (baz if foo) needed by bar)",
            "conflict for providers of foo",
        ]),
    );
}

// Perl-BSSolv t/supplements.t
#[test]
fn supplements() {
    let repo = "
P: a = 1-1
P: a1 = 1-1
P: b = 1-1 p
s: a a1
P: c = 1-1 p
C: b
s: a1
P: d = 1-1
C: c
P: e = 1-1
P: x = 1-1
R: y
P: y1 = 1-1 y
P: y2 = 1-1 y
s: e
P: f = 1-1
s: (a and d)
P: n1 = 1-1
P: n2 = 1-1
s: (n1 unless (n3 if foo))
";
    case(repo, "Expandflags: dosupplements", &["a"], Ok(&["a", "b"]));
    case(
        repo,
        "Expandflags: dosupplements",
        &["a1"],
        Err(&["c conflicts with b"]),
    );
    case(
        repo,
        "Expandflags: dosupplements",
        &["a1", "d"],
        Ok(&["a1", "b", "d"]),
    );
    case(
        repo,
        "Expandflags: dosupplements",
        &["x"],
        Err(&["have choice for y needed by x: y1 y2"]),
    );
    case(
        repo,
        "Expandflags: dosupplements",
        &["x", "e"],
        Ok(&["e", "x", "y2"]),
    );
    case(
        repo,
        "Expandflags: dosupplements",
        &["a", "d"],
        Ok(&["a", "b", "d", "f"]),
    );
    case(repo, "Expandflags: dosupplements", &["n1"], Ok(&["n1"]));
}
#[test]
fn ordered_output_preserves_distinct_direct_and_transitive_phases() {
    let (mut pool, config) = fixture("P: a = 1-1\nR: z y\nP: y = 1-1\nP: z = 1-1\nP: u = 1-1", "");
    let expander = Expander::new(&mut pool, &config);
    let result = expander
        .expand(&mut pool, &ExpandRequest::from_args(["a", "a", "u"]))
        .expect("direct and transitive requirements are available");
    assert_eq!(result.packages, ["a", "u", "z", "y"]);
}

#[test]
fn foreign_native_dependencies_preserve_the_direct_boundary() {
    let (mut pool, config) = fixture(
        "P: a = 1-1\nR: indirect\nP: direct = 1-1\nM: foreign\nP: indirect = 1-1\nM: foreign",
        "Binarytype: deb",
    );
    let expander = Expander::new(&mut pool, &config);
    let result = expander
        .expand(
            &mut pool,
            &ExpandRequest::from_args(["--extractnative--", "direct", "a", "direct"]),
        )
        .expect("native providers are available");
    assert_eq!(result.packages, ["a"]);
    assert_eq!(result.native, ["direct", "--directdepsend--", "indirect"]);
}

#[test]
fn allowed_native_dependencies_require_an_any_qualifier() {
    let (mut pool, config) = fixture("P: tool = 1-1\nM: allowed", "Binarytype: deb");
    let expander = Expander::new(&mut pool, &config);
    let native = ExpandRequest::from_args(["--extractnative--", "tool:any"]);
    let result = expander
        .expand(&mut pool, &native)
        .expect("any-architecture provider");
    assert!(result.packages.is_empty());
    assert_eq!(result.native, ["tool:any"]);

    let local = ExpandRequest::from_args(["--extractnative--", "tool:any", "tool"]);
    let result = expander
        .expand(&mut pool, &local)
        .expect("an installed provider supersedes native extraction");
    assert_eq!(result.packages, ["tool"]);
    assert!(result.native.is_empty());
}

#[test]
fn ignores_repository_conflicts_but_not_explicit_job_conflicts() {
    let (mut pool, config) = fixture("P: a = 1-1\nC: b\nP: b = 1-1", "");
    let expander = Expander::new(&mut pool, &config);
    let ignore = ExpandRequest::from_args(["a", "b", "--ignoreconflicts--"]);
    assert_eq!(
        expander
            .expand(&mut pool, &ignore)
            .expect("repository conflict suppressed")
            .packages,
        ["a", "b"]
    );
    let explicit = ExpandRequest::from_args(["a", "b", "!b", "--ignoreconflicts--"]);
    let problems = expander
        .expand(&mut pool, &explicit)
        .expect_err("explicit conflict persists");
    assert_eq!(
        problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["b is in conflict"]
    );
}

#[test]
fn per_request_ignores_do_not_mutate_project_rules() {
    let (mut pool, config) = fixture("P: a = 1-1\nR: missing", "Ignore: missing");
    let expander = Expander::new(&mut pool, &config);
    let override_request = ExpandRequest::from_args(["a", "--ignoreignore--"]);
    let temporary_ignore = ExpandRequest::from_args(["a", "--ignoreignore--", "-a:missing"]);
    let require_with_project_rules = ExpandRequest::from_args(["a"]);
    assert!(matches!(
        expander
            .expand(&mut pool, &override_request)
            .expect_err("missing provider")
            .as_slice(),
        [ExpandProblem::NoProvider { dependency, .. }] if dependency == "missing"
    ));
    assert_eq!(
        expander
            .expand(&mut pool, &temporary_ignore)
            .expect("scoped ignore")
            .packages,
        ["a"]
    );
    assert_eq!(
        expander
            .expand(&mut pool, &require_with_project_rules)
            .expect("project ignore")
            .packages,
        ["a"]
    );
}

#[test]
fn wrong_pool_is_distinct_from_an_unprepared_pool() {
    let mut pool = Pool::new();
    let expander = Expander::new(&mut pool, &ExpanderConfig::default());
    let request = ExpandRequest::from_args(["a"]);
    assert_eq!(
        expander.expand(&mut pool, &request),
        Err(vec![ExpandProblem::UnpreparedPool])
    );
    let (mut other, _) = fixture("P: a = 1-1", "");
    assert_eq!(
        expander.expand(&mut other, &request),
        Err(vec![ExpandProblem::DifferentPool])
    );
}

#[test]
fn expand_debug_reports_choice_phases_and_selected_providers_byte_for_byte() {
    let (mut pool, mut config) =
        fixture("P: a = 1-1\nR: p\nP: b = 1-1 p\nP: c = 1-1 p", "Prefer: c");
    config.expand_debug = 4;
    let expander = Expander::new(&mut pool, &config);
    let request = ExpandRequest::from_args(["a"]);
    assert_eq!(
        expander
            .expand(&mut pool, &request)
            .expect("preferred provider c")
            .packages,
        ["a", "c"]
    );
    assert_eq!(
        expander.take_debug_trace(),
        b"expand args: a\n\
          added a@fixture because of (direct):a\n\
          --- now doing normal dependencies\n\
          --- now doing normal dependencies\n\
          undecided about a:p: b@fixture c@fixture\n\
          --- now doing undecided dependencies\n\
          added c@fixture because of a:p\n"
    );
}

#[test]
fn failed_expansion_retains_debug_output_and_version_hints_in_order() {
    let (mut pool, mut config) = fixture("P: a = 1-1", "");
    config.expand_debug = 4;
    let expander = Expander::new(&mut pool, &config);
    expander.debug("building a\n");
    let request = ExpandRequest::from_args(["a = 2"]);
    let problems = expander
        .expand(&mut pool, &request)
        .expect_err("version 2 is absent");
    let problems: Vec<_> = problems.iter().map(ToString::to_string).collect();
    assert_eq!(problems, ["nothing provides a = 2", "(got version 1-1)"]);
    assert_eq!(
        expander.take_debug_trace(),
        b"building a\n\
          expand args: a = 2\n\
          --- now doing normal dependencies\n\
          nothing provides a = 2\n\
          a-1-1@fixture has version 1-1\n"
    );
}
