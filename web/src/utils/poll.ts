/** Runs fn every `ms` while the tab is visible, and once straight away when it becomes visible again. Returns a stop function. */
export function poll(fn: () => void, ms: number): () => void {
  let last = Date.now();
  const run = () => {
    last = Date.now();
    fn();
  };
  const t = window.setInterval(() => {
    if (!document.hidden) run();
  }, ms);
  const onVis = () => {
    if (!document.hidden && Date.now() - last >= ms) run();
  };
  document.addEventListener("visibilitychange", onVis);
  return () => {
    window.clearInterval(t);
    document.removeEventListener("visibilitychange", onVis);
  };
}

/** For setState(prev => same(prev, next)): keeps the old object when nothing changed, so React skips the re-render. */
export function same<T>(prev: T, next: T): T {
  return JSON.stringify(prev) === JSON.stringify(next) ? prev : next;
}
