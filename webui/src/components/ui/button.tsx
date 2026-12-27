// Adapted from shadcn/ui (MIT): https://ui.shadcn.com/r/styles/base-vega/button.json
import { Button as ButtonPrimitive } from "@base-ui/react/button";
import { cva, type VariantProps } from "class-variance-authority";
import { mergeClassName } from "./merge-class-name";

const buttonVariants = cva(
  "tw:group/button tw:inline-flex tw:box-border tw:[font-family:inherit] tw:p-0 tw:no-underline tw:shrink-0 tw:items-center tw:justify-center tw:rounded-md tw:border tw:bg-clip-padding tw:text-sm tw:font-medium tw:whitespace-nowrap tw:transition-[background-color,border-color,color,box-shadow,translate] tw:focus:outline-hidden tw:select-none tw:focus-visible:border-ring tw:focus-visible:ring-3 tw:focus-visible:ring-focus tw:motion-safe:active:not-aria-[haspopup]:translate-y-px tw:disabled:pointer-events-none tw:disabled:opacity-50 tw:aria-invalid:border-destructive tw:aria-invalid:ring-3 tw:aria-invalid:ring-destructive/20 tw:dark:aria-invalid:border-destructive/50 tw:dark:aria-invalid:ring-destructive/40 tw:[&_svg]:pointer-events-none tw:[&_svg]:shrink-0 tw:[&_svg:not([class*='size-'])]:size-4 tw:motion-reduce:transition-none",
  {
    variants: {
      variant: {
        // Use one default action per action bar; keep tools and alternatives outline.
        default:
          "tw:border-transparent tw:bg-primary tw:text-primary-foreground tw:hover:bg-[color-mix(in_oklab,var(--primary),black_8%)] tw:dark:border-link-foreground tw:dark:hover:bg-[color-mix(in_oklab,var(--primary),white_8%)]",
        outline:
          "tw:border-button-outline tw:bg-background tw:text-foreground tw:shadow-xs tw:hover:bg-muted tw:aria-expanded:bg-muted tw:aria-disabled:cursor-not-allowed tw:aria-disabled:border-dashed tw:aria-disabled:text-muted-foreground tw:dark:bg-input/30 tw:dark:hover:bg-input/50",
        secondary:
          "tw:border-transparent tw:bg-secondary tw:text-secondary-foreground tw:hover:bg-[color-mix(in_oklab,var(--secondary),var(--foreground)_5%)] tw:aria-expanded:bg-secondary tw:aria-expanded:text-secondary-foreground",
        ghost:
          "tw:border-transparent tw:bg-transparent tw:text-inherit tw:hover:bg-muted tw:hover:text-foreground tw:aria-expanded:bg-muted tw:aria-expanded:text-foreground tw:dark:hover:bg-muted/50",
        "destructive-outline":
          "tw:border-destructive tw:bg-transparent tw:text-destructive tw:hover:bg-destructive/8 tw:dark:hover:bg-destructive/12",
        // Reserve the solid fill for the final action in a confirmation dialog.
        destructive:
          "tw:border-transparent tw:bg-destructive tw:text-destructive-foreground tw:hover:bg-[color-mix(in_oklab,var(--destructive),black_8%)] tw:dark:hover:bg-[color-mix(in_oklab,var(--destructive),white_8%)]",
        link: "tw:border-transparent tw:bg-transparent tw:text-link-foreground tw:hover:bg-accent tw:hover:text-accent-foreground",
      },
      size: {
        default:
          "tw:h-9 tw:gap-1.5 tw:px-2.5 tw:in-data-[slot=button-group]:rounded-md tw:has-data-[icon=inline-end]:pr-2 tw:has-data-[icon=inline-start]:pl-2",
        xs: "tw:h-6 tw:gap-1 tw:rounded-[min(var(--tw-radius-md),8px)] tw:px-2 tw:text-xs tw:in-data-[slot=button-group]:rounded-md tw:has-data-[icon=inline-end]:pr-1.5 tw:has-data-[icon=inline-start]:pl-1.5 tw:[&_svg:not([class*='size-'])]:size-3",
        sm: "tw:h-8 tw:gap-1 tw:rounded-[min(var(--tw-radius-md),10px)] tw:px-2.5 tw:in-data-[slot=button-group]:rounded-md tw:has-data-[icon=inline-end]:pr-1.5 tw:has-data-[icon=inline-start]:pl-1.5",
        lg: "tw:h-10 tw:gap-1.5 tw:px-2.5 tw:has-data-[icon=inline-end]:pr-2 tw:has-data-[icon=inline-start]:pl-2",
        icon: "tw:size-9",
        "icon-xs":
          "tw:size-6 tw:rounded-[min(var(--tw-radius-md),8px)] tw:in-data-[slot=button-group]:rounded-md tw:[&_svg:not([class*='size-'])]:size-3",
        "icon-sm":
          "tw:size-8 tw:rounded-[min(var(--tw-radius-md),10px)] tw:in-data-[slot=button-group]:rounded-md",
        "icon-lg": "tw:size-10",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

function Button({
  className,
  variant = "default",
  size = "default",
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-slot="button"
      className={mergeClassName(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}

export { Button, buttonVariants };
