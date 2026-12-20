// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/spotlight.json
import {
  motion,
  useSpring,
  useTransform,
  type SpringOptions,
} from "motion/react";
import { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

export type SpotlightProps = {
  className?: string;
  size?: number;
  springOptions?: SpringOptions;
};

const defaultSpring = { bounce: 0 };

// Mount inside a positioned element. The overlay clips itself without changing
// the host's overflow, so host focus outlines and menus remain visible.
function MotionSpotlight({
  className,
  size = 200,
  springOptions = defaultSpring,
}: SpotlightProps) {
  const overlayRef = useRef<HTMLSpanElement>(null);
  const [isHovered, setIsHovered] = useState(false);
  const mouseX = useSpring(0, springOptions);
  const mouseY = useSpring(0, springOptions);
  const x = useTransform(mouseX, (latest) => latest - size / 2);
  const y = useTransform(mouseY, (latest) => latest - size / 2);

  useEffect(() => {
    const overlay = overlayRef.current;
    const host = overlay?.parentElement;
    if (!overlay || !host) return;

    const move = (event: PointerEvent, immediate: boolean) => {
      const rect = overlay.getBoundingClientRect();
      const nextX = event.clientX - rect.left;
      const nextY = event.clientY - rect.top;
      if (immediate) {
        mouseX.jump(nextX);
        mouseY.jump(nextY);
      } else {
        mouseX.set(nextX);
        mouseY.set(nextY);
      }
    };

    const listeners = new AbortController();
    const { signal } = listeners;
    host.addEventListener(
      "pointerenter",
      (event) => {
        if (event.pointerType === "touch") return;
        move(event, true);
        setIsHovered(true);
      },
      { signal },
    );
    host.addEventListener(
      "pointermove",
      (event) => {
        if (event.pointerType !== "touch") move(event, false);
      },
      { signal },
    );
    host.addEventListener("pointerleave", () => setIsHovered(false), {
      signal,
    });

    return () => listeners.abort();
  }, [mouseX, mouseY]);

  return (
    <span
      ref={overlayRef}
      aria-hidden="true"
      className="tw:pointer-events-none tw:absolute tw:inset-0 tw:overflow-hidden tw:rounded-[inherit]"
    >
      <motion.span
        className={cn(
          "tw:absolute tw:top-0 tw:left-0 tw:rounded-full tw:bg-radial tw:from-zinc-100 tw:via-zinc-200 tw:to-zinc-400 tw:blur-xl tw:transition-opacity tw:duration-200 tw:dark:from-zinc-50 tw:dark:via-zinc-100 tw:dark:to-zinc-200",
          isHovered ? "tw:opacity-100" : "tw:opacity-0",
          className,
        )}
        style={{ width: size, height: size, x, y }}
      />
    </span>
  );
}

export function Spotlight(props: SpotlightProps) {
  const reducedMotion = usePrefersReducedMotion();
  return reducedMotion ? null : <MotionSpotlight {...props} />;
}
