module bag {
  // A finite, unordered in-flight bag. Duplicate delivery retains the message
  // instead of adding copies; dropping and ordinary delivery both remove it.
  pure def send(bag: Set[a], message: a): Set[a] =
    bag.union(Set(message))

  pure def take(bag: Set[a], message: a): Set[a] =
    bag.exclude(Set(message))
}
