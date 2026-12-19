import { useTranslations } from "next-intl";

import { HUNTING_RUN_STATUSES } from "@/lib/hunting-api";

/** Names a hunting run state in the current language. */
export function useHuntingStatusLabel(): (status: string) => string {
  const t = useTranslations("hunting.status");
  return (status) => (HUNTING_RUN_STATUSES.has(status) ? t(status) : status);
}
