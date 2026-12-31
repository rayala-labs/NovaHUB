import { lazy, useState, type ComponentType } from "react";

/** React.lazy that renders synchronously once the chunk has been preloaded. Plain lazy() always suspends on its first render (and
 * React holds a revealed fallback for ~300 ms), so a prefetched tab would flash a skeleton. The component type is fixed per mount,
 * so a chunk finishing while a page is open never remounts it. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function lazyPage<M>(load: () => Promise<M>, pick: (m: M) => ComponentType<any>) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let ready: ComponentType<any> | null = null;
  const preload = () =>
    load().then((m) => {
      ready = pick(m);
      return m;
    });
  const Lazy = lazy(() => preload().then((m) => ({ default: pick(m) })));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  function Page(props: any) {
    const [C] = useState(() => ready ?? Lazy);
    return <C {...props} />;
  }
  return Object.assign(Page, { preload });
}
