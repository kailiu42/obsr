import type { Schema } from "../../api/client";

export function isLayerProject(
  role: Schema["YoctoRoleName"] | null | undefined,
) {
  return role === "layer" || role === "bitbake";
}
