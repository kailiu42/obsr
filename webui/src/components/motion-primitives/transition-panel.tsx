// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/transition-panel.json
import {
  AnimatePresence,
  motion,
  useIsPresent,
  type HTMLMotionProps,
  type MotionProps,
  type Variant,
} from "motion/react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

export type TransitionPanelProps = Omit<MotionProps, "variants"> & {
  children: ReactNode[];
  className?: string;
  activeIndex: number;
  variants?: { enter: Variant; center: Variant; exit: Variant };
};

const defaultVariants = {
  enter: { opacity: 0 },
  center: { opacity: 1 },
  exit: { opacity: 0 },
};

function Panel({ children, ...props }: HTMLMotionProps<"div">) {
  const isPresent = useIsPresent();
  return (
    <motion.div {...props} inert={!isPresent}>
      {children}
    </motion.div>
  );
}

export function TransitionPanel({
  children,
  className,
  variants = defaultVariants,
  activeIndex,
  ...motionProps
}: TransitionPanelProps) {
  const reducedMotion = usePrefersReducedMotion();
  const panel = children[activeIndex];
  return (
    <div className={cn("tw:relative", className)}>
      {reducedMotion ? (
        <div key={activeIndex}>{panel}</div>
      ) : (
        <AnimatePresence
          initial={false}
          mode="popLayout"
          custom={motionProps.custom}
        >
          <Panel
            key={activeIndex}
            variants={variants}
            initial="enter"
            animate="center"
            exit="exit"
            {...motionProps}
          >
            {panel}
          </Panel>
        </AnimatePresence>
      )}
    </div>
  );
}
