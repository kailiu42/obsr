# Read the initialized export value; trace metadata and set order are incidental.
def itf_set:
  .["#set"] | if type == "array" then . else error("expected an ITF set") end;

def persisted_name:
  (if type == "object" and keys == ["tag", "value"] then .tag else . end)
  | if type == "string" and test("\\A[a-z][a-z0-9_]*\\z")
    then . else error("expected a persisted lowercase name") end;

def transition:
  .["#tup"] | if type == "array" and length == 2 then map(persisted_name)
  else error("expected an ITF transition pair") end;

def table:
  {
    machine: (.machine | persisted_name),
    states: (.states | itf_set | map(persisted_name) | sort),
    initial: (.initial | itf_set | map(persisted_name) | sort),
    transitions: (.transitions | itf_set | map(transition) | sort)
  };

.states[0]
| (if has("transitionTables") then
    .transitionTables | if type == "array" then . else error("expected an ITF list") end
   else [.transitionTable] end)
| {version: 1, machines: map(table)}
