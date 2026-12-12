use obsr_db::transitions::TransitionExport;

#[test]
fn publication_and_signing_transitions_match_quint() {
    let model: TransitionExport =
        serde_json::from_str(include_str!("../../../spec/publish/transitions.json"))
            .expect("decode the checked-in Quint publish transition export");
    let mut database = TransitionExport::current();
    database
        .machines
        .retain(|table| matches!(table.machine.as_str(), "sign_tasks" | "published_repos"));
    assert_eq!(
        database, model,
        "signing or publication diverged from M2; update the spec and regenerate its transition export"
    );
}
