fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile the shared wire schema, not the internal protocol crate. Only
    // the standalone QA client links the generated code.
    let schema = "../obsr-proto/proto";
    let gateway = format!("{schema}/obsr/worker/v1/gateway.proto");
    let session = format!("{schema}/obsr/worker/v1/session.proto");
    println!("cargo::rerun-if-changed={gateway}");
    println!("cargo::rerun-if-changed={session}");
    tonic_prost_build::configure()
        .build_server(false)
        .build_transport(false)
        .compile_fds(protox::compile([gateway], [schema])?)?;
    Ok(())
}
