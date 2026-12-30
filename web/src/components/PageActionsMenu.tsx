import { ActionsMenu } from "./ListTable";
import { RefreshButton } from "./RefreshButton";
import { usePageActionsValue } from "../utils/pageActions";

/** Page Actions: only when the page registered Refresh, Export, or links. Print only with those — never an empty menu. */
export function PageActionsMenu() {
  const a = usePageActionsValue();
  const has = !!(a.onRefresh || (a.exports && a.exports.length) || (a.links && a.links.length));
  return (
    <>
      <RefreshButton />
      {has ? <ActionsMenu onRefresh={a.onRefresh} exports={a.exports} links={a.links} onPrint={() => window.print()} /> : null}
    </>
  );
}
