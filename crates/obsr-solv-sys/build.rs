use std::{env, path::PathBuf};

fn main() {
    let source = PathBuf::from("vendor/libsolv");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed=native.c");
    println!("cargo:rerun-if-changed=native.h");
    println!("cargo:rerun-if-env-changed=OBSR_SOLV_SANITIZE");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_FUZZING");

    let mut cmake = cmake::Config::new(&source);
    cmake
        .define("CMAKE_INSTALL_LIBDIR", "lib")
        .define("CMAKE_POLICY_VERSION_MINIMUM", "3.5")
        .define("DISABLE_SHARED", "ON")
        .define("ENABLE_RPMPKG", "ON")
        .define("ENABLE_DEBIAN", "ON")
        .define("ENABLE_ARCHREPO", "ON")
        .define("ENABLE_APK", "ON")
        .define("ENABLE_ZLIB_COMPRESSION", "ON")
        .define("ENABLE_LZMA_COMPRESSION", "ON")
        .define("ENABLE_ZSTD_COMPRESSION", "ON")
        .define("ENABLE_COMPLEX_DEPS", "ON")
        .define("MULTI_SEMANTICS", "ON")
        // libsolv's USE_OWN_QSORT is selected by disabling both libc probes.
        .define("HAVE_QSORT_R", "OFF")
        .define("HAVE___QSORT_R", "OFF")
        // cmake prepends `build/` under OUT_DIR; these upstream target names build
        // just the two archives without compiling the command-line programs.
        .build_target("libsolvext");
    let mut native = cc::Build::new();
    let sanitizer = env::var("OBSR_SOLV_SANITIZE").unwrap_or_default();
    if !sanitizer.is_empty() {
        for name in sanitizer.split(',') {
            match name {
                "address" => {} // Rust's -Zsanitizer=address supplies the final ASan runtime.
                "undefined" => {
                    // Rust has no UBSan runtime; report these violations by trapping.
                    cmake.cflag("-fsanitize-trap=undefined");
                    native.flag("-fsanitize-trap=undefined");
                }
                _ => panic!("unsupported OBSR_SOLV_SANITIZE value: {name}"),
            }
        }
        let flag = format!("-fsanitize={sanitizer}");
        // The pinned native hash functions use wrapping arithmetic on signed IDs.
        cmake
            .cflag(&flag)
            .cflag("-fno-omit-frame-pointer")
            .cflag("-fwrapv");
        if sanitizer.split(',').any(|name| name == "undefined") {
            // Two upstream idioms are benign on x86-64 but trap under UBSan, so exempt
            // only the vendored code (the shim keeps both checks):
            // - md5.c's SET() macro deliberately uses unaligned 32-bit loads;
            // - repo_apk.c calls solv_chksum_add through a `(void *)`-cast callback type.
            // This must follow -fsanitize=undefined, which would re-enable them.
            cmake.cflag("-fno-sanitize=alignment,function");
        }
        native
            .flag(&flag)
            .flag("-fno-omit-frame-pointer")
            .flag("-fwrapv");
    }
    if env::var_os("CARGO_CFG_FUZZING").is_some() {
        let flag = "-fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp";
        cmake.cflag(flag);
        native.flag(flag);
    }

    // The static extension target does not depend on the core CMake target.
    cmake.build();
    cmake
        .always_configure(false)
        .build_target("libsolv")
        .build();
    let build = out.join("build");

    let wrappers = out.join("inline.c");
    bindgen::Builder::default()
        .header("native.h")
        .clang_arg(format!("-I{}", source.join("src").display()))
        .clang_arg(format!("-I{}", source.join("ext").display()))
        .clang_arg(format!("-I{}", build.join("src").display()))
        .allowlist_function("obsr_.*|pool_(id2str|strn2id|rel2id|free|errstr|setarch|match_dep|match_nevr|installable|evrcmp_str)|repo_(create|free|free_solvable|internalize|lookup_str|lookup_void|set_str|set_poolstr|unset|add_poolstr_array)|solvable_(lookup_void|get_location|lookup_checksum)|testcase_(str2dep|dep2str)|pool_(dep2str|parserpmrichdep)|solv_chksum_type2str|queue_free")
        .allowlist_type("obsr_.*|solv_knownid")
        .allowlist_var("DISTTYPE_(RPM|DEB|ARCH|APK)|REL_.*|EVRCMP_COMPARE|SOLVID_META|SYSTEMSOLVABLE")
        .prepend_enum_name(false)
        .layout_tests(false)
        .wrap_static_fns(true)
        .wrap_static_fns_path(&wrappers)
        .generate()
        .expect("generate bindings to pinned libsolv (libclang is required)")
        .write_to_file(out.join("bindings.rs"))
        .expect("write libsolv bindings");

    for dir in [source.join("src"), source.join("ext"), build.join("src")] {
        native.flag(format!("-isystem{}", dir.display()));
    }
    native
        .files(["native.c".into(), wrappers])
        .include(".")
        .compile("obsr_solv_native");

    println!(
        "cargo:rustc-link-search=native={}",
        build.join("ext").display()
    );
    println!(
        "cargo:rustc-link-search=native={}",
        build.join("src").display()
    );
    for library in ["static=solvext", "static=solv", "z", "lzma", "zstd"] {
        println!("cargo:rustc-link-lib={library}");
    }
}
