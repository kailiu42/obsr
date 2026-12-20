import { cn } from "@/lib/utils";

type StateClassName<State> = string | ((state: State) => string | undefined);

// Keep Base UI's state callback intact while allowing ordinary class overrides.
export function mergeClassName<State>(
  base: string,
  override?: StateClassName<State>,
): StateClassName<State> {
  return typeof override === "function"
    ? (state) => cn(base, override(state))
    : cn(base, override);
}
