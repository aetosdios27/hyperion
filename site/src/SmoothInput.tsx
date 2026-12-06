import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type InputHTMLAttributes,
} from "react";
import { motion, useReducedMotion } from "motion/react";

type SmoothInputProps = Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange"> & {
  value: string;
  onChange: (value: string) => void;
};

/**
 * Native <input> with a spring-gliding violet caret (Monkeytype / Warp style).
 * Keeps native autofill, paste, selection, validation, and mobile keyboards intact.
 */
export function SmoothInput({ value, onChange, className = "", ...props }: SmoothInputProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const mirrorRef = useRef<HTMLSpanElement>(null);
  const reduced = useReducedMotion();

  const [focused, setFocused] = useState(false);
  const [hasSelection, setHasSelection] = useState(false);
  const [typing, setTyping] = useState(false);
  const [caretX, setCaretX] = useState(0);
  const idleTimer = useRef<number | null>(null);

  const measure = useCallback(() => {
    const input = inputRef.current;
    const mirror = mirrorRef.current;
    if (!input || !mirror) return;

    const start = input.selectionStart ?? value.length;
    const end = input.selectionEnd ?? start;
    setHasSelection(start !== end);

    mirror.textContent = value.slice(0, start);
    const paddingLeft = Number.parseFloat(getComputedStyle(input).paddingLeft) || 16;
    const paddingRight = Number.parseFloat(getComputedStyle(input).paddingRight) || 16;
    const rawX = paddingLeft + mirror.getBoundingClientRect().width - input.scrollLeft;
    const maxX = Math.max(paddingLeft, input.clientWidth - paddingRight);
    setCaretX(Math.min(Math.max(paddingLeft, rawX), maxX));
  }, [value]);

  const bumpTyping = useCallback(() => {
    setTyping(true);
    if (idleTimer.current !== null) window.clearTimeout(idleTimer.current);
    idleTimer.current = window.setTimeout(() => setTyping(false), 420);
  }, []);

  useLayoutEffect(() => {
    measure();
  }, [measure]);

  useEffect(() => {
    return () => {
      if (idleTimer.current !== null) window.clearTimeout(idleTimer.current);
    };
  }, []);

  const showCaret = focused && !hasSelection;

  return (
    <div className="relative w-full">
      {/* Hidden mirror span matching the input's exact monospace metrics for pixel-accurate caret tracking. */}
      <span
        ref={mirrorRef}
        aria-hidden="true"
        className="pointer-events-none invisible fixed left-0 top-0 whitespace-pre font-mono text-[13.5px]"
      />

      <input
        {...props}
        ref={inputRef}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
          bumpTyping();
        }}
        onFocus={(e) => {
          setFocused(true);
          props.onFocus?.(e);
          requestAnimationFrame(measure);
        }}
        onBlur={(e) => {
          setFocused(false);
          setTyping(false);
          props.onBlur?.(e);
        }}
        onKeyDown={(e) => {
          bumpTyping();
          props.onKeyDown?.(e);
          requestAnimationFrame(measure);
        }}
        onKeyUp={(e) => {
          props.onKeyUp?.(e);
          measure();
        }}
        onClick={(e) => {
          props.onClick?.(e);
          measure();
        }}
        onSelect={(e) => {
          props.onSelect?.(e);
          measure();
        }}
        onScroll={(e) => {
          props.onScroll?.(e);
          measure();
        }}
        className={`caret-transparent ${className}`}
      />

      {showCaret && (
        <motion.span
          aria-hidden="true"
          initial={false}
          animate={{
            x: caretX,
            opacity: typing || reduced ? 1 : [1, 0.15, 1],
          }}
          transition={{
            x: reduced ? { duration: 0 } : { type: "spring", stiffness: 620, damping: 38, mass: 0.35 },
            opacity:
              typing || reduced
                ? { duration: 0.08 }
                : { duration: 0.95, repeat: Infinity, ease: "easeInOut" },
          }}
          className="pointer-events-none absolute left-0 top-1/2 h-[18px] w-[2px] -translate-y-1/2 bg-violet-hi shadow-[0_0_8px_rgb(155_126_255/0.75)]"
        />
      )}
    </div>
  );
}
