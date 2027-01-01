import { formatRate } from "../lib/format";
import { useSmoothed } from "../lib/useSmoothed";

/** A speed that counts to its new value, in step with the ring's total. */
export function Rate({ value }: { value: number }) {
  return <>{formatRate(useSmoothed(value))}</>;
}
