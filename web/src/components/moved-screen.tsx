"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { useTranslations } from "next-intl";

/** What an old address shows until the screen it leads to has loaded. */
export function MovedScreen({ to }: { to: string }) {
  const t = useTranslations("common");
  const router = useRouter();
  React.useEffect(() => {
    router.replace(to);
  }, [router, to]);

  return (
    <div className="flex flex-col items-start gap-2 p-6 text-sm">
      <h1 className="font-medium text-base">{t("moving")}</h1>
      <Link href={to} className="underline underline-offset-2">
        {t("moveNow")}
      </Link>
    </div>
  );
}
