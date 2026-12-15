use obsr_db::build::BuildError;
use obsr_model::types::FileName;

use super::*;

#[tokio::test]
async fn release_reselects_a_volatile_fallback_and_deselects_an_unchanged_binary() {
    const LIB_NAME: &str = "lib.rpm";

    let mut fixture = Fixture::start().await;
    let [first, second] = [
        fixture.plan.targets[0].repository_id,
        fixture.plan.targets[1].repository_id,
    ];
    let producer = Producer::Package(fixture.plan.targets[0].producer.clone());
    let input = &fixture.plan.inputs[0];
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin old release fixture");
    let app = PgBinaries
        .find_file(
            &mut tx,
            &target(input.repository_id),
            &Producer::Package(input.producer.clone()),
            &input.files[0].filename,
        )
        .await
        .expect("look up source app")
        .expect("source app exists")
        .file;
    let mut library = rpm("lib-1-1.noarch.rpm", app.origin);
    let BinaryKind::Package(header) = &mut library.kind else {
        panic!("library RPM needs a package header");
    };
    header.name = "lib".to_owned();
    let upload = BinaryFile {
        origin: BinaryOrigin::Upload,
        ..library.clone()
    };
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'released-app') RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *tx)
    .await
    .expect("create the previous release package");
    let head = seed_revision(&mut tx, package, "app.spec").await;
    let (_, upload_id) = index(&mut tx, first, &Producer::Volatile, &upload, LIB_NAME).await;
    let (first_generation, _) = index(&mut tx, first, &producer, &library, LIB_NAME).await;
    let (second_generation, retained_id) = index(&mut tx, second, &producer, &app, FULL_NAME).await;
    tx.commit().await.expect("commit the previous release");
    for (destination, generation) in fixture
        .plan
        .targets
        .iter_mut()
        .zip([first_generation, second_generation])
    {
        destination.package_id = Some(package);
        destination.head_id = Some(head);
        destination.generation = generation;
    }

    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let mut verified = receipts(&fixture.plan, &lease);
    let lib_name: FileName = LIB_NAME.parse().expect("valid library selection name");
    let app_name: FileName = FULL_NAME.parse().expect("valid app selection name");
    for receipt in &mut verified {
        if receipt.repository_id == first {
            receipt.full.push(Selection::Existing {
                name: lib_name.clone(),
                binary_id: upload_id,
            });
        } else {
            receipt.full = vec![Selection::Remove {
                name: app_name.clone(),
            }];
        }
    }
    PgTransfers
        .verify(pool, &lease, &verified)
        .await
        .expect("verify the fallback and removal");
    PgTransfers
        .commit(pool, &lease)
        .await
        .expect("commit the new release");

    let mut conn = pool.acquire().await.expect("inspect the new release");
    let selected = PgBinaries
        .resolve_full(&mut conn, &target(first), &[lib_name])
        .await
        .expect("resolve the fallback library");
    let [fallback] = selected.as_slice() else {
        panic!("expected the library to remain selected: {selected:?}");
    };
    assert_eq!(fallback.binary.id, upload_id);
    assert_eq!(fallback.binary.package, Producer::Volatile);
    assert_eq!(fallback.binary.file, upload);
    assert!(
        PgBinaries
            .find_file(&mut conn, &target(first), &producer, &library.filename)
            .await
            .expect("look up the previous library")
            .is_none(),
        "the previous winner must be removed from the producer's results"
    );
    let retained = PgBinaries
        .find_file(&mut conn, &target(second), &producer, &app.filename)
        .await
        .expect("look up the reimported app")
        .expect("deselecting the app must not remove its binary");
    assert_eq!(retained.id, retained_id, "the app row must be retained");
    assert!(
        PgBinaries
            .resolve_full(&mut conn, &target(second), &[app_name])
            .await
            .expect("look up the removed app selection")
            .is_empty(),
        "the removal must apply even though the binary did not change"
    );
    drop(conn);
    fixture.db.close().await;
}

#[tokio::test]
async fn existing_full_selection_from_another_target_rolls_back_the_release() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let mut verified = receipts(&fixture.plan, &lease);
    // Receipts are in target order. Fail on the second destination after the
    // first has installed its outputs and appended its publication intent.
    verified[1].full = vec![Selection::Existing {
        name: FULL_NAME.parse().expect("valid app selection name"),
        binary_id: fixture.plan.inputs[0].files[0].binary_id,
    }];
    PgTransfers
        .verify(pool, &lease, &verified)
        .await
        .expect("verify the receipt before resolving live target IDs");
    let error = PgTransfers
        .commit(pool, &lease)
        .await
        .expect_err("the selected row belongs to the source repository, not the destination");
    assert!(
        matches!(error, TransferError::Build(BuildError::Conflict)),
        "{error:?}"
    );
    assert_no_release_import(pool, &fixture).await;
    assert_eq!(
        PgTransfers
            .get(pool, lease.id)
            .await
            .expect("read the state after rollback")
            .state,
        TransferState::Verified
    );
    fixture.db.close().await;
}
