# Read exactly one schema-1 plan (-s) before interpreting an empty list as a skip.
# Names and paths must also be safe as CLI arguments, output records and cache paths.
def name:
  type == "string" and test("\\A[[:alnum:]_][[:alnum:]_.-]*\\z");

def names:
  type == "array" and all(.[]; name);

def fuzz_dir:
  type == "string" and (split("/")
    | last == "fuzz"
      and all(.[]; . != "." and . != ".." and test("\\A[[:alnum:]_. -]+\\z")));

if length == 1 and (.[0]
  | type == "object"
    and .schema == 1
    and (.kani | type == "object" and (.pr | names) and (.nightly | names))
    and (.fuzz | type == "array"
      and all(.[]; type == "object" and (.package | name) and (.dir | fuzz_dir) and (.target | name)))
    and (.loom | names))
then .[0]
else error("verify-plan must emit one valid schema-1 plan")
end
