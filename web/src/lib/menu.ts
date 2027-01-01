import type { Component } from "svelte";
import Activity from "@lucide/svelte/icons/activity";
import ArrowLeftRight from "@lucide/svelte/icons/arrow-left-right";
import AppWindow from "@lucide/svelte/icons/app-window";
import BadgeInfo from "@lucide/svelte/icons/badge-info";
import Ban from "@lucide/svelte/icons/ban";
import BookUser from "@lucide/svelte/icons/book-user";
import Boxes from "@lucide/svelte/icons/boxes";
import Cable from "@lucide/svelte/icons/cable";
import ChartColumn from "@lucide/svelte/icons/chart-column";
import EthernetPort from "@lucide/svelte/icons/ethernet-port";
import FileKey from "@lucide/svelte/icons/file-key-2";
import Fingerprint from "@lucide/svelte/icons/fingerprint";
import FlaskConical from "@lucide/svelte/icons/flask-conical";
import Folder from "@lucide/svelte/icons/folder";
import Gauge from "@lucide/svelte/icons/gauge";
import Globe from "@lucide/svelte/icons/globe";
import History from "@lucide/svelte/icons/history";
import IdCard from "@lucide/svelte/icons/id-card";
import LayoutDashboard from "@lucide/svelte/icons/layout-dashboard";
import ListChecks from "@lucide/svelte/icons/list-checks";
import Mail from "@lucide/svelte/icons/mail";
import MapIcon from "@lucide/svelte/icons/map";
import Monitor from "@lucide/svelte/icons/monitor";
import Network from "@lucide/svelte/icons/network";
import Package from "@lucide/svelte/icons/package";
import Plug from "@lucide/svelte/icons/plug";
import Radar from "@lucide/svelte/icons/radar";
import Route from "@lucide/svelte/icons/route";
import ScanSearch from "@lucide/svelte/icons/scan-search";
import ScrollText from "@lucide/svelte/icons/scroll-text";
import Send from "@lucide/svelte/icons/send";
import Server from "@lucide/svelte/icons/server";
import Settings from "@lucide/svelte/icons/settings";
import Share from "@lucide/svelte/icons/share-2";
import Shield from "@lucide/svelte/icons/shield";
import ShieldAlert from "@lucide/svelte/icons/shield-alert";
import ShieldCheck from "@lucide/svelte/icons/shield-check";
import Smartphone from "@lucide/svelte/icons/smartphone";
import Tags from "@lucide/svelte/icons/tags";
import UserCog from "@lucide/svelte/icons/user-cog";
import Users from "@lucide/svelte/icons/users";
import Waypoints from "@lucide/svelte/icons/waypoints";

type Entry = [page: string, icon: Component];
export interface Group {
  title: string;
  pages: Entry[];
}

/** Where each page is: the tabs at the top, and the menu at the side. */
export const menu: Record<string, Group[]> = {
  Dashboard: [{ title: "", pages: [["dashboard", LayoutDashboard]] }],
  Monitor: [
    { title: "Overview", pages: [["activity", ChartColumn]] },
    { title: "Logs", pages: [["traffic", ArrowLeftRight], ["threats", ShieldAlert], ["requests", Globe], ["audit", ScrollText]] },
    { title: "State", pages: [["sessions", Cable], ["health", Gauge], ["leases", Network], ["vpn", Waypoints], ["devices", Smartphone], ["routing", Share]] },
    { title: "Blocking", pages: [["blocked", Ban], ["lists", ListChecks]] },
    { title: "Tools", pages: [["capture", Radar]] },
  ],
  Policies: [
    { title: "Rules", pages: [["policy", Shield], ["nat", ArrowLeftRight]] },
    { title: "Inspection", pages: [["protection", ShieldCheck], ["detection", ScanSearch], ["app_id", AppWindow]] },
    { title: "Tools", pages: [["test", FlaskConical]] },
  ],
  Objects: [
    { title: "Addresses", pages: [["addresses", Monitor], ["address_groups", Folder]] },
    { title: "Services", pages: [["services", Plug], ["service_groups", Boxes]] },
    { title: "App-ID", pages: [["applications", AppWindow], ["url_categories", Globe]] },
    { title: "Order", pages: [["tags", Tags]] },
  ],
  Network: [
    { title: "Interfaces", pages: [["interfaces", EthernetPort], ["zones", MapIcon]] },
    { title: "Routing", pages: [["routes", Route], ["ospf", Share], ["ospf_interfaces", Cable]] },
    { title: "VPN", pages: [["tunnels", Waypoints], ["peers", Users], ["portal", Smartphone]] },
    { title: "Services", pages: [["dhcp", Network], ["dns", BookUser]] },
  ],
  Sites: [{ title: "Publishing", pages: [["sites", Globe], ["certificates", FileKey], ["proxy", Settings]] }],
  Device: [
    { title: "System", pages: [["device", Server], ["ha", Activity], ["versions", History], ["releases", Package]] },
    { title: "Access", pages: [["admins", UserCog], ["roles", IdCard], ["ldap", Fingerprint], ["ldap_groups", BadgeInfo]] },
    { title: "Messages", pages: [["email", Mail], ["syslog", Send]] },
  ],
};
export const tabOf = (page: string) => Object.keys(menu).find((t) => menu[t]!.some((g) => g.pages.some(([p]) => p === page)))!;
