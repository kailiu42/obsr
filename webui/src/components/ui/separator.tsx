// Adapted from shadcn/ui (MIT): https://ui.shadcn.com/r/styles/base-vega/separator.json
"use client";

import { Separator as SeparatorPrimitive } from "@base-ui/react/separator";
import { mergeClassName } from "./merge-class-name";

function Separator({
  className,
  orientation = "horizontal",
  ...props
}: SeparatorPrimitive.Props) {
  return (
    <SeparatorPrimitive
      data-slot="separator"
      orientation={orientation}
      className={mergeClassName(
        "tw:shrink-0 tw:bg-border tw:data-horizontal:h-px tw:data-horizontal:w-full tw:data-vertical:w-px tw:data-vertical:self-stretch",
        className,
      )}
      {...props}
    />
  );
}

export { Separator };
