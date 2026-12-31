import { useLayoutEffect, useRef, useState } from "react";

/** The element's width in CSS px, kept current. SVG charts draw at this width so their text stays at the app font size instead of
 *  scaling with a fixed viewBox. */
export function useWidth<T extends HTMLElement>(initial = 960, min = 240): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(initial);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const set = () => {
      if (!el.clientWidth) return;
      const cs = getComputedStyle(el);
      const inner = el.clientWidth - (parseFloat(cs.paddingLeft) || 0) - (parseFloat(cs.paddingRight) || 0);
      setW(Math.max(min, Math.floor(inner)));
    };
    set();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, [min]);
  return [ref, w];
}
