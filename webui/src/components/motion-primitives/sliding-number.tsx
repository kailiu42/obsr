// Adapted from Motion Primitives (MIT): https://motion-primitives.com/c/sliding-number.json
import {
  motion,
  useSpring,
  useTransform,
  type MotionValue,
} from "motion/react";
import { useEffect } from "react";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";

const spring = { stiffness: 280, damping: 18, mass: 0.3 };
const digits = "0123456789".split("");

function Glyph({
  position,
  digit,
}: {
  position: MotionValue<number>;
  digit: number;
}) {
  const y = useTransform(position, (latest) => {
    const offset = (10 + digit - (latest % 10)) % 10;
    return `${offset > 5 ? offset - 10 : offset}em`;
  });

  return (
    <motion.span
      style={{ y }}
      className="tw:absolute tw:inset-0 tw:flex tw:items-center tw:justify-center"
    >
      {digit}
    </motion.span>
  );
}

function Digit({ value }: { value: number }) {
  const position = useSpring(value, spring);
  useEffect(() => {
    position.set(value);
  }, [position, value]);

  return (
    <span className="tw:relative tw:inline-block tw:w-[1ch] tw:overflow-clip tw:leading-none">
      <span className="tw:invisible">0</span>
      {digits.map((digit, index) => (
        <Glyph key={digit} position={position} digit={index} />
      ))}
    </span>
  );
}

export type SlidingNumberProps = {
  value: number;
  padStart?: boolean;
  decimalSeparator?: string;
};

export function SlidingNumber({
  value,
  padStart = false,
  decimalSeparator = ".",
}: SlidingNumberProps) {
  const reducedMotion = usePrefersReducedMotion();
  const [mantissa = "", exponent] = Math.abs(value).toString().split("e");
  const [integer = "", fraction] = mantissa.split(".");
  const whole =
    padStart && value > -10 && value < 10 && !exponent
      ? integer.padStart(2, "0")
      : integer;
  const sign = value < 0 ? "-" : "";
  const suffix = exponent ? `e${exponent}` : "";
  const label = `${sign}${whole}${fraction ? decimalSeparator + fraction : ""}${suffix}`;

  if (reducedMotion || !Number.isFinite(value)) {
    return <span className="tw:tabular-nums">{label}</span>;
  }

  return (
    <span className="tw:tabular-nums">
      <span className="tw:sr-only">{label}</span>
      <span aria-hidden="true" className="tw:inline-flex tw:items-baseline">
        {sign}
        {Array.from(whole, (digit, i) => (
          <Digit key={whole.length - i} value={Number(digit)} />
        ))}
        {fraction && (
          <>
            {decimalSeparator}
            {Array.from(fraction, (digit, i) => (
              <Digit key={i} value={Number(digit)} />
            ))}
          </>
        )}
        {suffix}
      </span>
    </span>
  );
}
