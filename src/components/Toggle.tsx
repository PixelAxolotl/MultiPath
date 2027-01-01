interface Props {
  on: boolean;
  label: string;
  disabled?: boolean;
  ariaDisabled?: boolean;
  onChange: (on: boolean) => void;
}

/** A Windows 11 style on/off switch. */
export function Toggle({ on, label, disabled, ariaDisabled, onChange }: Props) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      className={on ? "toggle on" : "toggle"}
      disabled={disabled}
      aria-disabled={ariaDisabled}
      onClick={() => {
        if (!disabled && !ariaDisabled) onChange(!on);
      }}
    >
      <span className="knob" />
    </button>
  );
}
