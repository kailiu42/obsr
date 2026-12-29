#[path = "../../build/guest_agent.rs"]
mod guest_agent;

fn main() -> std::process::ExitCode {
    guest_agent::embed()
}
