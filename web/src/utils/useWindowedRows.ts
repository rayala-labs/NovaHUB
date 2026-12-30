import { useEffect, useLayoutEffect, useState, type RefObject } from "react";

/** Big tables (over `threshold` rows) render only the rows in view plus a margin; spacer rows keep the scrollbar honest.
 *  Smaller tables render everything, so nothing changes for them. */
export function useWindowedRows<T>(rows: T[], scrollRef: RefObject<HTMLElement | null>, threshold = 200, overscan = 12) {
  const on = rows.length > threshold;
  const [rowH, setRowH] = useState(36);
  const [view, setView] = useState({ top: 0, height: 800 });

  useEffect(() => {
    const el = scrollRef.current;
    if (!on || !el) return;
    // The wrapper may scroll itself, or the page around it may scroll; watch whichever element actually scrolls.
    const scroller = scrollParent(el);
    let raf = 0;
    const read = () => {
      raf = 0;
      const r = el.getBoundingClientRect();
      const box = scroller ? scroller.getBoundingClientRect() : { top: 0, height: window.innerHeight };
      const top = scroller === el ? el.scrollTop : Math.max(0, Math.round(box.top - r.top));
      const height = Math.round(box.height);
      setView((v) => (v.top === top && v.height === height ? v : { top, height }));
    };
    const onScroll = () => {
      if (!raf) raf = requestAnimationFrame(read);
    };
    read();
    const targets: (HTMLElement | Window)[] = [el, scroller ?? window];
    targets.forEach((t) => t.addEventListener("scroll", onScroll, { passive: true }));
    window.addEventListener("resize", onScroll);
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(onScroll) : null;
    ro?.observe(el);
    if (scroller) ro?.observe(scroller);
    return () => {
      targets.forEach((t) => t.removeEventListener("scroll", onScroll));
      window.removeEventListener("resize", onScroll);
      ro?.disconnect();
      if (raf) cancelAnimationFrame(raf);
    };
  }, [on, scrollRef]);

  useLayoutEffect(() => {
    if (!on) return;
    const tr = scrollRef.current?.querySelector("tbody tr:not(.virt-pad)") as HTMLElement | null;
    const h = tr?.offsetHeight;
    if (h && Math.abs(h - rowH) > 1) setRowH(h);
  });

  if (!on) return { slice: rows, padTop: 0, padBottom: 0, windowed: false };
  const head = 40;
  const first = Math.max(0, Math.floor((view.top - head) / rowH) - overscan);
  const count = Math.ceil(view.height / rowH) + overscan * 2;
  const last = Math.min(rows.length, first + count);
  return { slice: rows.slice(first, last), padTop: first * rowH, padBottom: (rows.length - last) * rowH, windowed: true };
}

/** Nearest element (the wrapper itself included) whose content scrolls vertically; null means the window scrolls. */
function scrollParent(el: HTMLElement): HTMLElement | null {
  for (let n: HTMLElement | null = el; n && n !== document.body; n = n.parentElement) {
    const oy = getComputedStyle(n).overflowY;
    if ((oy === "auto" || oy === "scroll" || oy === "overlay") && n.scrollHeight > n.clientHeight + 1) return n;
  }
  return null;
}
