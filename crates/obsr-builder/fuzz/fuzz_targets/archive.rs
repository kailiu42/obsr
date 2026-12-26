// SPDX-License-Identifier: GPL-2.0-or-later
#![no_main]

use std::fs::File;

use flate2::bufread::MultiGzDecoder;
use libfuzzer_sys::fuzz_target;
use obsr_builder::runtime::{
    archive::{ArchiveLimits, extract_cpio, extract_tar},
    fuzz_apk_archive, fuzz_apk_pkginfo, fuzz_arch_archive, fuzz_debian_archive,
};

fuzz_target!(|data: &[u8]| {
    let Some((&format, body)) = data.split_first() else {
        return;
    };
    if format % 7 == 6 {
        drop(fuzz_apk_pkginfo(body));
        return;
    }
    let dir = tempfile::tempdir().expect("create private fuzz extraction root");
    let root = File::open(dir.path()).expect("open fuzz extraction directory");
    let limits = ArchiveLimits {
        bytes: 64 * 1024,
        files: 128,
    };
    match format % 7 {
        0 => drop(extract_tar(body, &root, limits)),
        1 => drop(extract_cpio(body, &root, limits)),
        2 => drop(extract_tar(MultiGzDecoder::new(body), &root, limits)),
        3 => drop(fuzz_debian_archive(body, &root, limits)),
        4 => drop(fuzz_arch_archive(body, &root, limits)),
        _ => drop(fuzz_apk_archive(body, &root, limits)),
    }
});
