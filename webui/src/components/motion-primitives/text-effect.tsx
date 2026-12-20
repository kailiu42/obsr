// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/text-effect.json
import {
  AnimatePresence,
  motion,
  type Transition,
  type Variant,
  type Variants,
} from "motion/react";
import { memo, type CSSProperties, type JSX } from "react";
import { cn } from "@/lib/utils";
import { useRevealMotion } from "./use-prefers-reduced-motion";

export type PresetType = "blur" | "fade-in-blur" | "scale" | "fade" | "slide";
export type PerType = "word" | "char" | "line";

export type TextEffectProps = {
  children: string;
  per?: PerType;
  as?: keyof JSX.IntrinsicElements;
  variants?: { container?: Variants; item?: Variants };
  className?: string;
  preset?: PresetType;
  delay?: number;
  speedReveal?: number;
  speedSegment?: number;
  trigger?: boolean;
  onAnimationComplete?: () => void;
  onAnimationStart?: () => void;
  segmentWrapperClassName?: string;
  containerTransition?: Transition;
  segmentTransition?: Transition;
  style?: CSSProperties;
};

const staggerTimes: Record<PerType, number> = {
  char: 0.03,
  word: 0.05,
  line: 0.1,
};

const containerVariants: Variants = {
  hidden: { opacity: 0 },
  visible: { opacity: 1 },
};

const presetVariants: Record<PresetType, Variants> = {
  blur: {
    hidden: { opacity: 0, filter: "blur(12px)" },
    visible: { opacity: 1, filter: "blur(0px)" },
    exit: { opacity: 0, filter: "blur(12px)" },
  },
  "fade-in-blur": {
    hidden: { opacity: 0, y: 20, filter: "blur(12px)" },
    visible: { opacity: 1, y: 0, filter: "blur(0px)" },
    exit: { opacity: 0, y: 20, filter: "blur(12px)" },
  },
  scale: {
    hidden: { opacity: 0, scale: 0 },
    visible: { opacity: 1, scale: 1 },
    exit: { opacity: 0, scale: 0 },
  },
  fade: {
    hidden: { opacity: 0 },
    visible: { opacity: 1 },
    exit: { opacity: 0 },
  },
  slide: {
    hidden: { opacity: 0, y: 20 },
    visible: { opacity: 1, y: 0 },
    exit: { opacity: 0, y: 20 },
  },
};

let graphemes: Intl.Segmenter | undefined;

const Segment = memo(function Segment({
  segment,
  variants,
  per,
  wrapperClassName,
}: {
  segment: string;
  variants: Variants;
  per: PerType;
  wrapperClassName?: string;
}) {
  const className =
    per === "line"
      ? "tw:block tw:whitespace-pre-wrap"
      : "tw:inline-block tw:whitespace-pre";
  const content =
    per === "char" ? (
      <span aria-hidden="true" className={className}>
        {Array.from(
          (graphemes ??= new Intl.Segmenter(undefined, {
            granularity: "grapheme",
          })).segment(segment),
          ({ segment: char, index }) => (
            <motion.span key={index} variants={variants} className={className}>
              {char}
            </motion.span>
          ),
        )}
      </span>
    ) : (
      <motion.span aria-hidden="true" variants={variants} className={className}>
        {segment || (per === "line" ? "\u00a0" : "")}
      </motion.span>
    );
  return wrapperClassName ? (
    <span className={cn(className, wrapperClassName)}>{content}</span>
  ) : (
    content
  );
});

function withTransition(
  variant: Variant | undefined,
  defaults: Transition,
  overrides?: Transition,
): Variant {
  if (typeof variant === "function") {
    return (...args) => {
      const resolved = variant(...args);
      if (typeof resolved === "string") return resolved;
      return {
        ...resolved,
        transition: { ...defaults, ...resolved.transition, ...overrides },
      };
    };
  }
  return {
    ...variant,
    transition: { ...defaults, ...variant?.transition, ...overrides },
  };
}

function MotionTextEffect({
  children,
  per = "word",
  as = "p",
  variants,
  className,
  preset = "fade",
  delay = 0,
  speedReveal = 1,
  speedSegment = 1,
  trigger = true,
  onAnimationComplete,
  onAnimationStart,
  segmentWrapperClassName,
  containerTransition,
  segmentTransition,
  style,
  animateInitial,
}: TextEffectProps & { animateInitial: boolean }) {
  const MotionTag = motion[as as keyof typeof motion] as typeof motion.p;
  const baseContainer = variants?.container ?? containerVariants;
  const baseItem = variants?.item ?? presetVariants[preset];
  const staggerChildren = staggerTimes[per] / speedReveal;
  const duration = 0.3 / speedSegment;
  const container = {
    ...baseContainer,
    visible: withTransition(
      baseContainer.visible,
      { staggerChildren, delayChildren: delay },
      containerTransition,
    ),
    exit: withTransition(
      baseContainer.exit,
      { staggerChildren, staggerDirection: -1 },
      containerTransition,
    ),
  };
  const item = {
    ...baseItem,
    visible: withTransition(baseItem.visible, { duration }, segmentTransition),
    exit: withTransition(baseItem.exit, { duration }, segmentTransition),
  };

  return (
    <AnimatePresence initial={animateInitial} mode="popLayout">
      {trigger && (
        <MotionTag
          initial="hidden"
          animate="visible"
          exit="exit"
          variants={container}
          className={className}
          onAnimationComplete={onAnimationComplete}
          onAnimationStart={onAnimationStart}
          style={style}
        >
          <span className="tw:sr-only">{children}</span>
          {(per === "line"
            ? children.split("\n")
            : children.split(/(\s+)/)
          ).map((segment, index) => (
            <Segment
              key={`${index}-${segment}`}
              segment={segment}
              variants={item}
              per={per}
              wrapperClassName={segmentWrapperClassName}
            />
          ))}
        </MotionTag>
      )}
    </AnimatePresence>
  );
}

export function TextEffect(props: TextEffectProps) {
  const { reducedMotion, animateInitial } = useRevealMotion(props.trigger);
  if (!reducedMotion) {
    return <MotionTextEffect {...props} animateInitial={animateInitial} />;
  }

  const {
    as: Tag = "p",
    trigger = true,
    children,
    className,
    per,
    style,
  } = props;
  return trigger ? (
    <Tag
      className={cn(per === "line" && "tw:whitespace-pre-wrap", className)}
      style={style}
    >
      {children}
    </Tag>
  ) : null;
}
