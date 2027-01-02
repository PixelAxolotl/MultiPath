import { useEffect, useRef, useState } from "react";

/**
 * How long a number takes to reach its new value: a touch over the second between updates, so the
 * next one arrives while it's still moving. The bars in global.css move for as long.
 */
const GLIDE_MS = 1100;

/**
 * Moves a number toward its latest value at a constant speed, so once-a-second rates flow instead
 * of jumping. Easing out would slow down and speed up again with every update.
 */
export function useSmoothed(target: number, ms = GLIDE_MS): number {
  const [value, setValue] = useState(target);
  const from = useRef(target);

  useEffect(() => {
    const start = performance.now();
    const begin = from.current;
    let frame = requestAnimationFrame(function step(now) {
      // The first frame's time can be from just before the update.
      const t = Math.min(1, Math.max(0, (now - start) / ms));
      const next = begin + (target - begin) * t;
      from.current = next;
      setValue(next);
      if (t < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [target, ms]);

  return value;
}
