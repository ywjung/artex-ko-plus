"use client";

import { usePathname } from "next/navigation";

import { useTranslations } from "next-intl";

import { APP_CONFIG } from "@/config/app-config";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

// The menu's screens, the longest address first: /system/intercept/assets is also under /system/intercept.
const SCREENS = sidebarItems
  .flatMap((group) => group.items)
  .flatMap((item) => (item.subItems ? item.subItems : [item]))
  .sort((a, b) => b.url.length - a.url.length);

// The browser tab says which screen it is, by the name the menu gives it, so that several open
// tabs and the history can be told apart. A screen that is not in the menu goes by the app's title.
export function ScreenTitle() {
  const pathname = usePathname() ?? "";
  const t = useTranslations();
  const screen = SCREENS.find(({ url }) => pathname === url || pathname.startsWith(`${url}/`));
  if (screen) {
    const name = t.has(`Aegis.nav.${screen.id}`) ? t(`Aegis.nav.${screen.id}`) : t(`nav.item.${screen.id}`);
    return <title>{`${name} · ${APP_CONFIG.name}`}</title>;
  }
  if (pathname.startsWith("/login")) return <title>{`${t("auth.login.title")} · ${APP_CONFIG.name}`}</title>;
  return <title>{APP_CONFIG.meta.title}</title>;
}

// The same for one task, finding or guide. The browser shows the title that was added last.
export function ItemTitle({ name }: { name: string }) {
  return <title>{`${name} · ${APP_CONFIG.name}`}</title>;
}
