use obsr_db::transitions::TransitionExport;

#[test]
fn build_job_transitions_match_quint() {
    let model: TransitionExport =
        serde_json::from_str(include_str!("../../../spec/dispatch/transitions.json"))
            .expect("decode the checked-in Quint dispatch transition export");
    let mut database = TransitionExport::current();
    database
        .machines
        .retain(|table| table.machine == "build_jobs");

    assert_eq!(
        database, model,
        "build_jobs diverged from M1; update the spec and regenerate its transition export"
    );
}
