// Adapted from shadcn/ui (MIT): https://ui.shadcn.com/r/styles/base-vega/checkbox.json
"use client";

import { Checkbox as CheckboxPrimitive } from "@base-ui/react/checkbox";

import { CheckIcon, MinusIcon } from "lucide-react";
import { mergeClassName } from "./merge-class-name";

function Checkbox({ className, ...props }: CheckboxPrimitive.Root.Props) {
  return (
    <CheckboxPrimitive.Root
      data-slot="checkbox"
      className={mergeClassName(
        "tw:peer tw:box-border tw:bg-transparent tw:p-0 tw:relative tw:flex tw:size-4 tw:shrink-0 tw:items-center tw:justify-center tw:rounded-[4px] tw:border tw:border-input tw:shadow-xs tw:transition-shadow tw:outline-none tw:group-has-disabled/field:opacity-50 tw:group-has-[:focus-visible]/field-label:ring-0 tw:group-has-[:focus-visible]/field-label:not-data-checked:border-input tw:after:absolute tw:after:-inset-x-3 tw:after:-inset-y-2 tw:focus-visible:border-ring tw:focus-visible:ring-3 tw:focus-visible:ring-focus tw:disabled:cursor-not-allowed tw:disabled:opacity-50 tw:aria-invalid:border-destructive tw:aria-invalid:ring-3 tw:aria-invalid:ring-destructive/20 tw:aria-invalid:aria-checked:border-primary tw:dark:bg-input/30 tw:dark:aria-invalid:border-destructive/50 tw:dark:aria-invalid:ring-destructive/40 tw:data-checked:border-primary tw:data-checked:bg-primary tw:data-checked:text-primary-foreground tw:data-indeterminate:border-primary tw:data-indeterminate:bg-primary tw:data-indeterminate:text-primary-foreground tw:group-has-[:focus-visible]/field-label:data-checked:border-primary tw:dark:data-checked:bg-primary tw:motion-reduce:transition-none",
        className,
      )}
      {...props}
    >
      <CheckboxPrimitive.Indicator
        data-slot="checkbox-indicator"
        className="tw:grid tw:place-content-center tw:text-current tw:transition-none tw:[&>svg]:size-3.5"
      >
        <CheckIcon
          aria-hidden="true"
          className="tw:in-data-indeterminate:hidden"
        />
        <MinusIcon
          aria-hidden="true"
          className="tw:hidden tw:in-data-indeterminate:block"
        />
      </CheckboxPrimitive.Indicator>
    </CheckboxPrimitive.Root>
  );
}

export { Checkbox };
