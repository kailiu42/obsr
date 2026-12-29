use std::process::ExitCode;

#[path = "../../build/component.rs"]
mod component;
#[path = "../../build/guest_agent.rs"]
mod guest_agent;

fn main() -> ExitCode {
    let status = component::main();
    if status == ExitCode::SUCCESS {
        guest_agent::embed()
    } else {
        status
    }
}
