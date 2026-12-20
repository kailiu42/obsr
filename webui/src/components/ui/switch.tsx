// Adapted from shadcn/ui (MIT): https://ui.shadcn.com/r/styles/base-vega/switch.json
"use client";

import { Switch as SwitchPrimitive } from "@base-ui/react/switch";
import { mergeClassName } from "./merge-class-name";

function Switch({
  className,
  size = "default",
  ...props
}: SwitchPrimitive.Root.Props & {
  size?: "sm" | "default";
}) {
  return (
    <SwitchPrimitive.Root
      data-slot="switch"
      data-size={size}
      className={mergeClassName(
        "tw:peer tw:box-border tw:bg-transparent tw:p-0 tw:group/switch tw:relative tw:inline-flex tw:shrink-0 tw:items-center tw:rounded-full tw:border tw:border-transparent tw:shadow-xs tw:transition-[background-color,border-color,box-shadow] tw:outline-none tw:group-has-[:focus-visible]/field-label:border-transparent tw:group-has-[:focus-visible]/field-label:ring-0 tw:after:absolute tw:after:-inset-x-3 tw:after:-inset-y-2 tw:focus-visible:border-ring tw:focus-visible:ring-3 tw:focus-visible:ring-focus tw:aria-invalid:border-destructive tw:aria-invalid:ring-3 tw:aria-invalid:ring-destructive/20 tw:data-[size=default]:h-[18.4px] tw:data-[size=default]:w-[32px] tw:data-[size=sm]:h-[14px] tw:data-[size=sm]:w-[24px] tw:dark:aria-invalid:border-destructive/50 tw:dark:aria-invalid:ring-destructive/40 tw:data-checked:bg-primary tw:data-unchecked:bg-input tw:dark:data-unchecked:bg-input/80 tw:data-disabled:cursor-not-allowed tw:data-disabled:opacity-50 tw:motion-reduce:transition-none",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        data-slot="switch-thumb"
        className="tw:pointer-events-none tw:block tw:rounded-full tw:bg-background tw:ring-0 tw:transition-transform tw:group-data-[size=default]/switch:size-4 tw:group-data-[size=sm]/switch:size-3 tw:data-checked:translate-x-[calc(100%-2px)] tw:rtl:data-checked:-translate-x-[calc(100%-2px)] tw:dark:data-checked:bg-primary-foreground tw:dark:data-unchecked:bg-foreground tw:motion-reduce:transition-none"
      />
    </SwitchPrimitive.Root>
  );
}

export { Switch };
