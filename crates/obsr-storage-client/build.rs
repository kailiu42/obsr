#[cfg(not(any(feature = "buildinfo", feature = "sign")))]
fn main() {}

#[cfg(any(feature = "buildinfo", feature = "sign"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");
    #[cfg(feature = "sign")]
    compile("proto/obsr/sign/v1/sign.proto", true)?;
    #[cfg(feature = "buildinfo")]
    compile(
        "proto/obsr/buildinfo/v1/buildinfo.proto",
        cfg!(feature = "grpc-server"),
    )?;
    Ok(())
}

#[cfg(any(feature = "buildinfo", feature = "sign"))]
fn compile(proto: &str, build_server: bool) -> Result<(), Box<dyn std::error::Error>> {
    let descriptors = protox::compile([proto], ["proto"])?;
    tonic_prost_build::configure()
        .build_server(build_server)
        .build_transport(false)
        .compile_fds(descriptors)?;
    Ok(())
}
