"use client";

import { RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";

// In place of a screen that failed to draw. The buttons load a page from the server instead of
// drawing the screen again: after an update an open tab still asks for files that are gone.
export function ScreenError({ error }: { error: Error }) {
  const t = useTranslations("screenError");
  return (
    <div className="mx-auto flex w-full max-w-xl flex-col items-start gap-4 px-4 py-16">
      <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
      <p className="text-muted-foreground text-sm leading-relaxed">{t("description")}</p>
      <pre className="w-full whitespace-pre-wrap break-words rounded-md bg-muted p-3 font-mono text-xs">
        {error.message}
      </pre>
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => window.location.reload()}>
          <RefreshCwIcon /> {t("reload")}
        </Button>
        <Button asChild variant="outline">
          <a href="/dashboard/">{t("home")}</a>
        </Button>
      </div>
    </div>
  );
}
