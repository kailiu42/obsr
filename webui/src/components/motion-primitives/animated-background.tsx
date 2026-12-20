// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/animated-background.json
import { AnimatePresence, motion, type Transition } from "motion/react";
import {
  Children,
  cloneElement,
  useId,
  useState,
  type HTMLAttributes,
  type ReactElement,
} from "react";
import { cn } from "@/lib/utils";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

type Item = ReactElement<
  HTMLAttributes<HTMLElement> & { "data-id": string; "data-checked"?: string }
>;

export type AnimatedBackgroundProps = {
  children: Item | (Item | null | undefined | false)[];
  value?: string | null;
  defaultValue?: string;
  onValueChange?: (newActiveId: string | null) => void;
  className?: string;
  transition?: Transition;
  enableHover?: boolean;
};

export function AnimatedBackground({
  children,
  value,
  defaultValue,
  onValueChange,
  className,
  transition,
  enableHover = false,
}: AnimatedBackgroundProps) {
  const [internalValue, setInternalValue] = useState(defaultValue ?? null);
  const activeId = value === undefined ? internalValue : value;
  const uniqueId = useId();
  const reducedMotion = usePrefersReducedMotion();
  const backgroundClassName = cn(
    "tw:pointer-events-none tw:absolute tw:inset-0",
    className,
  );

  function select(id: string | null) {
    if (id === activeId) return;
    if (value === undefined) setInternalValue(id);
    onValueChange?.(id);
  }

  return Children.map(children, (child) => {
    if (!child) return null;
    const id = child.props["data-id"];
    const isActive = activeId === id;
    const events: HTMLAttributes<HTMLElement> = enableHover
      ? {
          onMouseEnter(event) {
            child.props.onMouseEnter?.(event);
            if (!event.defaultPrevented) select(id);
          },
          onMouseLeave(event) {
            child.props.onMouseLeave?.(event);
            if (!event.defaultPrevented) select(null);
          },
          onFocus(event) {
            child.props.onFocus?.(event);
            if (!event.defaultPrevented) select(id);
          },
          onBlur(event) {
            child.props.onBlur?.(event);
            if (
              !event.defaultPrevented &&
              !event.currentTarget.contains(event.relatedTarget)
            ) {
              select(null);
            }
          },
        }
      : {
          onClick(event) {
            child.props.onClick?.(event);
            if (!event.defaultPrevented) select(id);
          },
        };

    return cloneElement(
      child,
      {
        ...events,
        className: cn("tw:relative tw:inline-flex", child.props.className),
        "data-checked": String(isActive),
      },
      <>
        {reducedMotion ? (
          isActive && (
            <span aria-hidden="true" className={backgroundClassName} />
          )
        ) : (
          <AnimatePresence initial={false}>
            {isActive && (
              <motion.span
                aria-hidden="true"
                layoutId={`background-${uniqueId}`}
                className={backgroundClassName}
                transition={transition}
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
              />
            )}
          </AnimatePresence>
        )}
        <span className="tw:relative tw:z-10 tw:w-full">
          {child.props.children}
        </span>
      </>,
    );
  });
}
