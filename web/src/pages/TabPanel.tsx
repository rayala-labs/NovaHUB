import { Suspense } from "react";
import { lazyPage } from "../utils/lazyPage";
import { ComingSoon } from "../components/ComingSoon";
import { Skeleton } from "../components/Skeleton";
import type { SettingsSection } from "./SettingsPage";
import type { TabId } from "../types";

/* Each section is its own chunk, fetched the first time it is opened (and prefetched when the browser is idle). */
const loadDemConfigPage = () => import("./DemConfigPage");
const DemConfigPage = lazyPage(loadDemConfigPage, (m) => m.DemConfigPage);
const loadFsLogixPage = () => import("./FsLogixPage");
const FsLogixPage = lazyPage(loadFsLogixPage, (m) => m.FsLogixPage);
const loadInfrastructurePage = () => import("./InfrastructurePage");
const InfrastructurePage = lazyPage(loadInfrastructurePage, (m) => m.InfrastructurePage);
const CriticalPoolsPage = lazyPage(() => import("./CriticalPoolsPage"), (m) => m.CriticalPoolsPage);
const CapacityWallPage = lazyPage(() => import("./CapacityWallPage"), (m) => m.CapacityWallPage);
const TeamKpisPage = lazyPage(() => import("../components/PodUsageScorecard"), (m) => m.TeamKpisPage);
const loadDashboardPage = () => import("./DashboardPage");
const DashboardPage = lazyPage(loadDashboardPage, (m) => m.DashboardPage);
const loadSettingsPage = () => import("./SettingsPage");
const SettingsPage = lazyPage(loadSettingsPage, (m) => m.SettingsPage);
const MonitoringPage = lazyPage(() => import("./NotificationsCard"), (m) => m.MonitoringPage);
const loadMonitor = () => import("./MonitorPages");
const AlarmsPage = lazyPage(loadMonitor, (m) => m.AlarmsPage);
const ProblemMachinesPage = lazyPage(loadMonitor, (m) => m.ProblemMachinesPage);
const loadHistoryViews = () => import("./HistoryViews");
const ChangesPage = lazyPage(loadHistoryViews, (m) => m.ChangesPage);
const loadReachLists = () => import("./ReachLists");
const ReachListPage = lazyPage(loadReachLists, (m) => m.ReachListPage);
const NutanixPage = lazyPage(() => import("./NutanixPage"), (m) => m.NutanixPage);
const loadEnvLists = () => import("./EnvironmentLists");
const MachinesList = lazyPage(loadEnvLists, (m) => m.MachinesList);
const ApplicationsList = lazyPage(loadEnvLists, (m) => m.ApplicationsList);
const loadHelpdesk = () => import("./HelpdeskPage");
const HelpdeskPage = lazyPage(loadHelpdesk, (m) => m.default);
const loadDirectory = () => import("./DirectoryPage");
const ServiceAccountsView = lazyPage(loadDirectory, (m) => m.ServiceAccountsView);
const EntitledGroupsView = lazyPage(loadDirectory, (m) => m.EntitledGroupsView);
const loadReportsPage = () => import("./ReportsPage");
const ReportsPage = lazyPage(loadReportsPage, (m) => m.ReportsPage);
const MyDashboardsPage = lazyPage(() => import("./MyDashboardsPage"), (m) => m.MyDashboardsPage);
const AboutPage = lazyPage(() => import("./AboutPage"), (m) => m.AboutPage);

const ALL = [DemConfigPage.preload, FsLogixPage.preload, InfrastructurePage.preload, DashboardPage.preload, SettingsPage.preload, AlarmsPage.preload, ReportsPage.preload, ReachListPage.preload, MachinesList.preload, HelpdeskPage.preload, ChangesPage.preload, ServiceAccountsView.preload];
/** Warm the chunks after first paint so later tab switches don't wait on the network. */
export function prefetchSections() {
  const idle = (window as any).requestIdleCallback ?? ((fn: () => void) => window.setTimeout(fn, 1500));
  idle(() => ALL.forEach((l) => void l().catch(() => undefined)));
}

/** `tab` is the horizontal tab (only pages with several views have one), `sub` the second-row tab. */
type Props = { page: TabId; tab?: string; sub?: string };

export function TabPanel(props: Props) {
  return (
    <Suspense fallback={<Skeleton variant="page" />}>
      <Section {...props} />
    </Suspense>
  );
}

function Section({ page, tab, sub }: Props) {
  switch (page) {
    case "dashboard":
      return <DashboardPage />;
    case "helpdesk":
      return <HelpdeskPage key={`${tab}/${sub}`} view={tab} id={sub} />;
    case "alarms":
      if (tab === "changes") return <ChangesPage />;
      // Bare Alarms / Active opens on Infra (critical hosts).
      return <AlarmsPage key={`${tab}/${sub ?? "infra"}`} preset={sub === "recent" ? undefined : (sub || "infra")} initialTab={sub === "recent" || tab === "history" || tab === "recent" ? "recent" : "active"} />;
    case "problem-machines":
      return <ProblemMachinesPage />;
    case "my-dashboards":
      return <MyDashboardsPage />;
    case "vcenters":
    case "connection-servers":
    case "uags":
    case "clusters":
    case "datastores":
      return <ReachListPage key={page} type={page} />;
    case "nutanix":
      return <NutanixPage tab={tab} />;
    case "esxi-hosts":
      return <ReachListPage key={page} type="hosts" />;
    case "overview":
      if (tab === "clients" || tab === "logon") return <InfrastructurePage view={tab} />;
      if (tab === "critical-pools") return <CriticalPoolsPage />;
      if (tab === "capacity-wall") return <CapacityWallPage />;
      if (tab === "kpis") return <TeamKpisPage />;
      if (sub === "service-accounts") return <ServiceAccountsView />;
      return <ReachListPage key="services" type="services" />;
    case "environment":
      switch (tab) {
        case "farms":
          return <ReachListPage key="farms" type="farms" />;
        case "entitled-groups":
          return <EntitledGroupsView />;
        case "applications":
          return <ApplicationsList />;
        case "machines":
          return <MachinesList />;
        case "sites":
        case "rds-hosts":
        case "global-desktops":
        case "global-apps":
          return <ReachListPage key={tab} type={tab} />;
        case "pools":
          return <ReachListPage key="pools" type="pools" />;
        case "dem":
          return <DemConfigPage />;
        case "fslogix":
          return <FsLogixPage />;
        default:
          return <ReachListPage key="pods" type="pods" />;
      }
    case "reports":
      return <ReportsPage tab={tab} />;
    case "monitoring":
      return <MonitoringPage key={tab} section={tab ?? "status"} />;
    case "settings":
      return <SettingsPage section={(tab ?? "access") as SettingsSection} sub={sub} />;
    case "about":
      return <AboutPage />;
    default:
      return <ComingSoon title="Unknown" />;
  }
}
