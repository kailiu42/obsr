#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use obsr_yocto::plan::{LayerSnapshot, PlanContext, parse_plan};

fn context() -> &'static PlanContext {
    static CONTEXT: OnceLock<PlanContext> = OnceLock::new();
    CONTEXT.get_or_init(|| PlanContext {
        layers: [(
            "Acme:meta-base".parse().expect("fixture layer"),
            LayerSnapshot {
                commit: "0123456789abcdef0123456789abcdef01234567"
                    .parse()
                    .expect("fixture commit"),
                regular_files: ["image.bb", "zlib.bb", "image.bbappend"]
                    .into_iter()
                    .map(|path| path.parse().expect("fixture path"))
                    .collect(),
            },
        )]
        .into_iter()
        .collect(),
        targets: ["image:do_build".into(), "optional".into()]
            .into_iter()
            .collect(),
        ..PlanContext::default()
    })
}

fuzz_target!(|bytes: &[u8]| {
    let _ = parse_plan(bytes, context());
});
