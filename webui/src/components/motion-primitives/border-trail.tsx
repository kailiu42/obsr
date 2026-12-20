// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/border-trail.json
import { motion, type Transition } from "motion/react";
import type { CSSProperties } from "react";
import { cn } from "@/lib/utils";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

export type BorderTrailProps = {
  className?: string;
  size?: number;
  transition?: Transition;
  onAnimationComplete?: () => void;
  style?: CSSProperties;
};

const defaultTransition: Transition = {
  repeat: Infinity,
  duration: 5,
  ease: "linear",
};

export function BorderTrail({
  className,
  size = 60,
  transition = defaultTransition,
  onAnimationComplete,
  style,
}: BorderTrailProps) {
  const reducedMotion = usePrefersReducedMotion();
  if (reducedMotion) return null;

  return (
    <span
      aria-hidden="true"
      className="tw:pointer-events-none tw:absolute tw:inset-0 tw:rounded-[inherit] tw:border tw:border-transparent tw:[mask-clip:padding-box,border-box] tw:[mask-composite:exclude] tw:[mask-image:linear-gradient(#000,#000),linear-gradient(#000,#000)]"
    >
      <motion.span
        className={cn("tw:absolute tw:aspect-square tw:bg-zinc-500", className)}
        style={{
          width: size,
          offsetPath: `rect(0 auto auto 0 round ${size}px)`,
          ...style,
        }}
        animate={{ offsetDistance: ["0%", "100%"] }}
        transition={transition}
        onAnimationComplete={onAnimationComplete}
      />
    </span>
  );
}
