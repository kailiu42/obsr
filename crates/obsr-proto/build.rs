fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");
    let descriptors = protox::compile(
        [
            "proto/obsr/worker/v1/gateway.proto",
            "proto/obsr/worker/v1/capability.proto",
            "proto/obsr/builder/v1/spec.proto",
            "proto/obsr/builder/v1/session.proto",
        ],
        ["proto"],
    )?;
    tonic_prost_build::configure()
        .build_transport(false)
        .skip_debug([
            ".obsr.worker.v1.AssignJob",
            ".obsr.worker.v1.LeaseRenewed",
            ".obsr.worker.v1.ResourceTelemetry",
            ".obsr.builder.v1.BuildSpec",
            ".obsr.builder.v1.Hello",
            ".obsr.builder.v1.Capabilities",
            ".obsr.builder.v1.Start",
            ".obsr.builder.v1.Log",
            ".obsr.builder.v1.File",
        ])
        .compile_fds(descriptors)?;
    Ok(())
}
