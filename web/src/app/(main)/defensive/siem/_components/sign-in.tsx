"use client";

import { KeyRoundIcon, ScanSearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { SiemSignIn } from "@/lib/siem-api";

import { stampLabel } from "./parts";

// Accounts an address got into after guessing passwords
// (securitysource/opensearch_signin.go).

export function SignInBadge({ signIns }: { signIns?: SiemSignIn[] }) {
  const t = useTranslations("siem.signIn");
  if (!signIns?.length) return null;
  return (
    <Badge variant="destructive" title={t("title")}>
      {t("badge")}
    </Badge>
  );
}

// Which account, after how many failures and when, each with a way to what
// the address did next.
export function SignInLines({ signIns, onTrace }: { signIns?: SiemSignIn[]; onTrace?: (signIn: SiemSignIn) => void }) {
  const t = useTranslations("siem.signIn");
  if (!signIns?.length) return null;
  return (
    <ul className="space-y-1" aria-label={t("badge")}>
      {signIns.map((s) => (
        <li key={`${s.account} ${s.at}`} className="flex flex-wrap items-center gap-1 text-red-700 dark:text-red-300">
          <KeyRoundIcon className="size-3.5 shrink-0" aria-hidden />
          <span className="min-w-0 break-all">
            {t(s.accounts ? "spray" : "account", {
              account: s.account,
              accounts: (s.accounts ?? 0).toLocaleString(),
              failures: s.failures.toLocaleString(),
              time: stampLabel(s.at),
            })}
          </span>
          {onTrace ? (
            <Button
              variant="ghost"
              size="sm"
              className="h-6 text-[11px] text-foreground"
              title={t("traceTitle")}
              onClick={() => onTrace(s)}
            >
              <ScanSearchIcon />
              {t("trace")}
            </Button>
          ) : null}
        </li>
      ))}
    </ul>
  );
}
