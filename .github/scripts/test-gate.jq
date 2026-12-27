["test-api", "test-backend", "test-db", "test-rest", "test-storage"] as $shards
| . as $jobs
| keys == (["changes", "test-ui-contracts"] + $shards | sort)
  and (
    if $event == "pull_request"
       and .changes.result == "success"
       and .changes.outputs.rust_tests == "false"
    then
      .["test-ui-contracts"].result == "success"
      and all($shards[]; $jobs[.].result == "skipped")
    else
      .["test-ui-contracts"].result == "skipped"
      and all($shards[]; $jobs[.].result == "success")
    end
  )
