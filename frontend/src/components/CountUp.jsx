// frontend/src/components/CountUp.jsx
import { useState, useEffect, useRef } from "react";

export default function CountUp({
  end,
  duration = 1400,
  decimals = 0,
  suffix = "",
  prefix = "",
  toLocale = true,
  className = "",
  style,
}) {
  const [v, setV] = useState(0);
  const raf = useRef();

  useEffect(() => {
    const t0 = performance.now();
    const step = (now) => {
      const p = Math.min((now - t0) / duration, 1);
      const eased = 1 - (1 - p) ** 3;
      setV(end * eased);
      if (p < 1) raf.current = requestAnimationFrame(step);
      else setV(end);
    };
    raf.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf.current);
  }, [end, duration]);

  let text;
  if (decimals > 0) text = v.toFixed(decimals);
  else if (toLocale) text = Math.round(v).toLocaleString();
  else text = String(Math.round(v));

  return (
    <span className={className} style={style}>
      {prefix}
      {text}
      {suffix}
    </span>
  );
}
