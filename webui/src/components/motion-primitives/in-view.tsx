// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/in-view.json
import {
  motion,
  useInView,
  type Transition,
  type UseInViewOptions,
  type Variant,
} from "motion/react";
import { useMemo, useRef, type ElementType, type ReactNode } from "react";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

export type InViewProps = {
  children: ReactNode;
  variants?: { hidden: Variant; visible: Variant };
  transition?: Transition;
  viewOptions?: UseInViewOptions;
  as?: ElementType;
  once?: boolean;
};

const defaultVariants = {
  hidden: { opacity: 0 },
  visible: { opacity: 1 },
};

function MotionInView({
  children,
  variants = defaultVariants,
  transition,
  viewOptions,
  as: Tag = "div",
  once,
}: InViewProps) {
  const ref = useRef<HTMLDivElement>(null);
  const isInView = useInView(ref, {
    ...viewOptions,
    once: once ?? viewOptions?.once,
  });
  const MotionTag = useMemo(() => motion.create(Tag), [Tag]);

  return (
    <MotionTag
      ref={ref}
      initial={viewOptions?.initial ? false : "hidden"}
      animate={isInView ? "visible" : "hidden"}
      variants={variants}
      transition={transition}
    >
      {children}
    </MotionTag>
  );
}

export function InView(props: InViewProps) {
  const reducedMotion = usePrefersReducedMotion();
  const { as: Tag = "div", children } = props;
  return reducedMotion ? <Tag>{children}</Tag> : <MotionInView {...props} />;
}
