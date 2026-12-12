# Keycloak >=26.6 requires the basic scope to include the sub claim in tokens.
# CreateDefaultClientScopes makes the built-in scopes available on import.
# Keycloak's setupOfflineTokens creates the built-in offline_access scope and role.
{
  "obsr-webui": ["basic", "profile", "email", "obsr-token"],
  "obsr-osc": ["basic", "profile", "email", "obsr-token"],
  "obsr-worker-default": ["basic", "obsr-token"],
  "obsr-ci": ["basic", "obsr-token"]
} as $required_default_scopes
| {"obsr-osc": ["offline_access"]} as $required_optional_scopes
| (["basic", "profile", "email", "offline_access"] + [.clientScopes[]?.name | strings]) as $known_scopes
| ["admin", "alice", "bob"] as $offline_users
| (.clients // []) as $clients
| (.users // []) as $users
| .attributes.CreateDefaultClientScopes == "true"
  and ((.defaultDefaultClientScopes // []) | index("offline_access") == null)
  and (($required_default_scopes | keys) - [$clients[].clientId] == [])
  and all($clients[];
    .clientId as $id
    | (.defaultClientScopes // []) as $defaults
    | (.optionalClientScopes // []) as $optional
    | .directAccessGrantsEnabled == false
      and ($defaults | type == "array")
      and ($optional | type == "array")
      and ($defaults + $optional - $known_scopes == [])
      and (($required_default_scopes[$id] // []) - $defaults == [])
      and (($required_optional_scopes[$id] // []) - $optional == [])
      and ($defaults | index("offline_access") == null)
      and ($id == "obsr-osc" or ($optional | index("offline_access") == null))
      and ($id != "obsr-webui" or .attributes["pkce.code.challenge.method"] == "S256")
  )
  and ($offline_users + ["service-account-obsr-worker-default", "service-account-obsr-ci"] - [$users[].username] == [])
  and all($users[];
    .username as $username
    | (.realmRoles // []) as $roles
    | ($roles | type == "array")
      and (if ($offline_users | index($username) != null)
           then .serviceAccountClientId == null and ($roles | index("offline_access") != null)
           else ($roles | index("offline_access") == null)
           end)
  )
  and ([$users[].id]
    | all(type == "string" and test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z"; "i"))
      and ((map(ascii_downcase) | unique | length) == length)
  )
