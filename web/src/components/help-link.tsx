"use client";

import { LifeBuoyIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { helpDocUrl } from "@/lib/help-docs";
import { cn } from "@/lib/utils";

// Opens a guide (optionally at one section) in a new tab, so a half-filled form
// on the current screen is not lost.
export function HelpLink({ doc, section, className }: { doc: string; section?: string; className?: string }) {
  const t = useTranslations("help");
  return (
    <a
      href={helpDocUrl(doc, section)}
      target="_blank"
      rel="noreferrer"
      title={t("openTitle")}
      className={cn(
        "inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1 text-muted-foreground text-xs hover:bg-muted hover:text-foreground",
        className,
      )}
    >
      <LifeBuoyIcon className="size-3.5" />
      {t("open")}
    </a>
  );
}
