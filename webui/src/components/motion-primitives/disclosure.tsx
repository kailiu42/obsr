// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/disclosure.json
import { Button } from "@base-ui/react/button";
import {
  AnimatePresence,
  motion,
  MotionConfig,
  type Transition,
  type Variant,
} from "motion/react";
import {
  Fragment,
  createContext,
  isValidElement,
  useContext,
  useId,
  useState,
  type ReactNode,
} from "react";
import { cn } from "@/lib/utils";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

const DisclosureContext = createContext<{
  open: boolean;
  toggle: () => void;
  contentId: string;
  variants: { expanded: Variant; collapsed: Variant };
} | null>(null);

const defaultVariants = {
  expanded: { height: "auto", opacity: 1 },
  collapsed: { height: 0, opacity: 0 },
};

function useDisclosure() {
  const context = useContext(DisclosureContext);
  if (!context)
    throw new Error("Disclosure parts must be rendered inside Disclosure");
  return context;
}

export type DisclosureProps = {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
  className?: string;
  variants?: { expanded: Variant; collapsed: Variant };
  transition?: Transition;
};

export function Disclosure({
  open: controlledOpen,
  defaultOpen = false,
  onOpenChange,
  children,
  className,
  transition,
  variants = defaultVariants,
}: DisclosureProps) {
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const open = controlledOpen ?? internalOpen;
  const contentId = useId();

  function toggle() {
    const next = !open;
    if (controlledOpen === undefined) setInternalOpen(next);
    onOpenChange?.(next);
  }

  return (
    <MotionConfig transition={transition}>
      <DisclosureContext.Provider value={{ open, toggle, contentId, variants }}>
        <div className={className}>{children}</div>
      </DisclosureContext.Provider>
    </MotionConfig>
  );
}

export function DisclosureTrigger({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  const { open, toggle, contentId } = useDisclosure();
  const render =
    isValidElement(children) && children.type !== Fragment
      ? children
      : undefined;
  const nativeButton =
    typeof render?.type !== "string" || render.type === "button";

  return (
    <Button
      render={render}
      nativeButton={nativeButton}
      aria-expanded={open}
      aria-controls={contentId}
      className={className}
      onClick={(event) => {
        if (!event.defaultPrevented) toggle();
      }}
    >
      {render ? undefined : children}
    </Button>
  );
}

export function DisclosureContent({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  const { open, variants, contentId } = useDisclosure();
  const reducedMotion = usePrefersReducedMotion();

  return (
    <div
      id={contentId}
      inert={!open}
      className={cn("tw:overflow-hidden", className)}
    >
      {reducedMotion ? (
        open && children
      ) : (
        <AnimatePresence initial={false}>
          {open && (
            <motion.div
              initial="collapsed"
              animate="expanded"
              exit="collapsed"
              variants={variants}
            >
              {children}
            </motion.div>
          )}
        </AnimatePresence>
      )}
    </div>
  );
}
