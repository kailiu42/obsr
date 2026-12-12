module time {
  // Zero is both the saturated countdown and the expired deadline.
  pure def decay(ticks: int): int = if (ticks > 0) ticks - 1 else 0
}
