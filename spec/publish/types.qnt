module protocol_types {
  type Event = { kind: str, i: int, j: int }
  type Config = { bugs: Set[str], multi: bool, budget: int }
  pure val ids = Set(1, 2)
}
