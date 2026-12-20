// Adapted from shadcn/ui (MIT): https://ui.shadcn.com/r/styles/base-vega/skeleton.json
import { cn } from "@/lib/utils";

function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="skeleton"
      className={cn(
        "tw:motion-safe:animate-pulse tw:rounded-md tw:bg-muted",
        className,
      )}
      {...props}
    />
  );
}

export { Skeleton };
