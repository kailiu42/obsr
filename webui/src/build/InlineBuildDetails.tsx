import {
  AnimatePresence,
  motion,
  useIsPresent,
  useReducedMotion,
} from "motion/react";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  BuildStatusDetails,
  useInlineBuildDetails,
} from "./BuildStatusDetails";

type Details = NonNullable<ReturnType<typeof useInlineBuildDetails>>;
type WrapDetails = (content: ReactNode, open: boolean) => ReactNode;
const collapsed = { height: 0, opacity: 0 };
const ease = "easeInOut";

function Disclosure({
  details,
  wrap,
  reduced,
}: {
  details: Details;
  wrap: WrapDetails;
  reduced: boolean;
}) {
  const open = useIsPresent();
  const content = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number>();
  useLayoutEffect(() => {
    const element = content.current;
    if (!element || reduced) return;
    const measure = () => setHeight(element.getBoundingClientRect().height);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [details.active, reduced]);
  const { package: pkg, repository, arch } = details.active.selection;
  const duration = reduced ? 0 : 0.2;

  return wrap(
    <motion.div
      className="build-inline-details"
      inert={!open}
      aria-hidden={open ? undefined : true}
      initial={reduced ? false : collapsed}
      animate={{ height: reduced ? "auto" : (height ?? "auto"), opacity: 1 }}
      exit={collapsed}
      transition={{ duration, ease }}
    >
      <div ref={content}>
        <BuildStatusDetails {...details}>
          {(diagnostics) => (
            <motion.div
              className="build-detail-diagnostics"
              key={JSON.stringify([pkg, repository, arch])}
              initial={reduced ? false : { opacity: 0.35 }}
              animate={{ opacity: 1 }}
              transition={{ duration, ease }}
            >
              {diagnostics}
            </motion.div>
          )}
        </BuildStatusDetails>
      </div>
    </motion.div>,
    open,
  );
}

export function InlineBuildDetails({
  rowKey,
  wrap,
}: {
  rowKey: string;
  wrap: WrapDetails;
}) {
  const details = useInlineBuildDetails(rowKey);
  const reduced = useReducedMotion() === true;
  const disclosure = details && (
    <Disclosure key={rowKey} details={details} wrap={wrap} reduced={reduced} />
  );

  return reduced ? (
    disclosure
  ) : (
    <AnimatePresence initial={false}>{disclosure}</AnimatePresence>
  );
}
