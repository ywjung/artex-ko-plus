"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { forgetLoadFailures, loadFailure, onLoadFailure } from "@/lib/load-failures";

// LoadFailureNotice says so while something on the open page could not be loaded: an
// empty list looks the same as a list the server did not send.
export function LoadFailureNotice() {
  const t = useTranslations("loadFailure");
  const pathname = usePathname();
  const reason = React.useSyncExternalStore(onLoadFailure, loadFailure, () => undefined);

  // biome-ignore lint/correctness/useExhaustiveDependencies: what failed belongs to the page that is left.
  React.useEffect(() => forgetLoadFailures, [pathname]);

  React.useEffect(() => {
    if (!reason) return;
    const id = toast.error(t("title"), {
      description: t("description", { reason }),
      position: "top-center",
      duration: Number.POSITIVE_INFINITY,
      closeButton: true,
      action: { label: t("reload"), onClick: () => window.location.reload() },
    });
    return () => void toast.dismiss(id);
  }, [reason, t]);

  return null;
}
