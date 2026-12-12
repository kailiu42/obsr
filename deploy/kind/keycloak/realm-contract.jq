# Keycloak >=26.6 requires the basic scope to include the sub claim in tokens.
# CreateDefaultClientScopes makes the built-in scopes available on import.
{
  "obsr-webui": ["basic", "profile", "email", "obsr-token"],
  "obsr-osc": ["basic", "profile", "email", "obsr-token"],
  "obsr-worker-default": ["basic", "obsr-token"],
  "obsr-ci": ["basic", "obsr-token"]
} as $required_scopes
| (["basic", "profile", "email"] + [.clientScopes[]?.name | strings]) as $known_scopes
| (.clients // []) as $clients
| (.users // []) as $users
| .attributes.CreateDefaultClientScopes == "true"
  and (($required_scopes | keys) - [$clients[].clientId] == [])
  and all($clients[];
    .clientId as $id
    | (.defaultClientScopes // []) as $defaults
    | (.optionalClientScopes // []) as $optional
    | .directAccessGrantsEnabled == false
      and ($defaults | type == "array")
      and ($optional | type == "array")
      and ($defaults + $optional - $known_scopes == [])
      and (($required_scopes[$id] // []) - $defaults == [])
      and ($id != "obsr-webui" or .attributes["pkce.code.challenge.method"] == "S256")
  )
  and ([
    "admin", "alice", "bob", "service-account-obsr-worker-default", "service-account-obsr-ci"
  ] - [$users[].username] == [])
  and ([$users[].id]
    | all(type == "string" and test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z"; "i"))
      and ((map(ascii_downcase) | unique | length) == length)
  )
