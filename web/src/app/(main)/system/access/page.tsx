"use client";

import * as React from "react";

import Link from "next/link";

import {
  ClockIcon,
  HistoryIcon,
  PlusIcon,
  RefreshCwIcon,
  RouterIcon,
  SendIcon,
  ShieldCheckIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { RemoteAccess, RemoteAccessEntry } from "@/lib/types";

// 서버가 최종 검증한다. 여기서는 빈 값과 눈에 띄는 오타만 먼저 걸러 낸다.
function looksLikeAddress(value: string): boolean {
  return /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(value);
}

// 허용을 얼마 동안 둘지. 값은 초이고 "0" 은 계속 허용이다. 서버가 자기 시계로 끝나는 시각을 정한다.
const TTL_CHOICES = [
  ["0", "ttlNone"],
  ["3600", "ttl1h"],
  ["28800", "ttl8h"],
  ["86400", "ttl1d"],
  ["604800", "ttl7d"],
  ["2592000", "ttl30d"],
] as const;

export default function RemoteAccessPage() {
  const t = useTranslations("remoteAccessPage");
  const code = (chunks: React.ReactNode) => <code className="rounded bg-muted px-1 py-0.5 font-mono">{chunks}</code>;
  const [state, setState] = React.useState<RemoteAccess | null>(null);
  const [cidr, setCidr] = React.useState("");
  const [note, setNote] = React.useState("");
  const [ttl, setTtl] = React.useState("0");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setState(await api.remoteAccess());
    } catch {
      toast.error(t("toast.loadFailed"));
    }
  }, [t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save(entries: RemoteAccessEntry[], done: string): Promise<RemoteAccess | null> {
    setSaving(true);
    try {
      // internal 은 서버가 붙여 주는 표시라 보내지 않는다.
      const next = await api.saveRemoteAccess(
        entries.map(({ cidr, note, expires, expires_in }) => ({ cidr, note, expires, expires_in })),
      );
      setState(next);
      toast.success(done);
      return next;
    } catch (e) {
      toast.error((e as Error).message);
      return null;
    } finally {
      setSaving(false);
    }
  }

  async function add(address: string, memo: string, seconds = 0) {
    if (!state) return;
    const value = address.trim();
    if (!value) {
      toast.error(t("toast.addressRequired"));
      return;
    }
    if (!looksLikeAddress(value)) {
      toast.error(t("toast.addressInvalid"));
      return;
    }
    const before = new Set(state.entries.map((entry) => entry.cidr));
    const entry: RemoteAccessEntry = { cidr: value, note: memo.trim() };
    if (seconds > 0) entry.expires_in = seconds;
    const next = await save([...state.entries, entry], t("toast.added"));
    if (next) {
      setCidr("");
      setNote("");
      setTtl("0");
      // 방금 넣은 범위가 Docker 내부 주소를 품으면 모든 기기가 통과하게 된다. 바로 알린다.
      if (next.entries.some((entry) => entry.internal && !before.has(entry.cidr))) {
        toast.warning(t("toast.addedInternal"), { duration: 12000 });
      }
    }
  }

  async function allowDenied(ip: string, internal: boolean) {
    if (internal && !window.confirm(t("denied.allowInternalConfirm", { ip }))) return;
    await add(ip, "");
  }

  async function setAlerts(enabled: boolean) {
    setSaving(true);
    try {
      setState(await api.setRemoteAlerts(enabled));
      toast.success(enabled ? t("toast.alertsOn") : t("toast.alertsOff"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function testAlerts() {
    setSaving(true);
    try {
      const { sent, results } = await api.testRemoteAlerts();
      const failed = results.filter((result) => !result.ok);
      if (results.length === 0) {
        toast.error(t("toast.alertTestNone"));
      } else if (failed.length === 0) {
        toast.success(t("toast.alertTestOk", { sent }));
      } else {
        toast.error(
          t("toast.alertTestFailed", {
            sent,
            total: results.length,
            failed: failed.map((result) => `${result.channel}: ${result.error ?? ""}`).join(" / "),
          }),
          { duration: 15000 },
        );
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function clearDenied() {
    if (!window.confirm(t("denied.clearConfirm"))) return;
    setSaving(true);
    try {
      setState(await api.clearRemoteDenied());
      toast.success(t("toast.deniedCleared"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(entry: RemoteAccessEntry) {
    if (!state || !window.confirm(t("deleteConfirm", { cidr: entry.cidr }))) return;
    await save(
      state.entries.filter((item) => item.cidr !== entry.cidr),
      t("toast.removed"),
    );
  }

  const entries = state?.entries ?? [];
  const denied = state?.denied ?? [];
  const forwarder = state?.forwarder;
  const lastRemote = state?.last_remote;
  const internal = state?.internal ?? [];
  const alerts = state?.alerts;
  // 포워더가 알려 온 값이 있으면 그 주소로 안내하고, 없으면 기본값으로 안내한다.
  const scheme = forwarder?.seen_at && !forwarder.tls ? "http" : "https";
  const port = forwarder?.port || 8790;

  function renderCertificate() {
    if (!forwarder?.tls || !forwarder.cert_expires) return null;
    const expires = new Date(forwarder.cert_expires);
    const days = Math.floor((expires.getTime() - Date.now()) / 86_400_000);
    const date = expires.toLocaleDateString();
    if (days < 0) {
      return (
        <p className="text-amber-700 dark:text-amber-600 text-xs leading-relaxed">
          {t.rich("forwarder.certExpired", { date, code })}
        </p>
      );
    }
    if (days <= 30) {
      return (
        <p className="text-amber-700 dark:text-amber-600 text-xs leading-relaxed">
          {t.rich("forwarder.certSoon", { days, date, code })}
        </p>
      );
    }
    return <p className="text-muted-foreground text-xs">{t("forwarder.certUntil", { date })}</p>;
  }

  function renderForwarder() {
    if (!state?.listener) return null;
    const on = forwarder?.active === true;
    return (
      <div className="flex flex-col gap-1 rounded-md border px-3 py-2 text-sm">
        <p className="flex items-center gap-2">
          <span
            aria-hidden="true"
            className={`h-2 w-2 shrink-0 rounded-full ${on ? "bg-emerald-500" : "bg-muted-foreground/40"}`}
          />
          <span className="font-medium">
            {on ? t("forwarder.on", { scheme: scheme.toUpperCase(), port }) : t("forwarder.off")}
          </span>
        </p>
        {on && !forwarder?.tls ? (
          <p className="text-amber-700 dark:text-amber-600 text-xs">{t("forwarder.plain")}</p>
        ) : null}
        {on && forwarder?.masked ? (
          <p className="text-amber-700 dark:text-amber-600 text-xs leading-relaxed">
            {t.rich("forwarder.masked", { code })}
          </p>
        ) : null}
        {on && !forwarder?.masked && internal.length > 0 ? (
          <p className="text-amber-700 dark:text-amber-600 text-xs leading-relaxed">
            {t.rich("forwarder.internalSeen", { ips: internal.join(", "), code })}
          </p>
        ) : null}
        {on ? renderCertificate() : null}
        {on ? null : <p className="text-muted-foreground text-xs">{t.rich("forwarder.offHint", { code })}</p>}
        <p className="text-muted-foreground text-xs">
          {lastRemote
            ? t.rich("forwarder.lastRemote", {
                ip: lastRemote.ip,
                at: new Date(lastRemote.at).toLocaleString(),
                code,
              })
            : t("forwarder.noRemote")}
        </p>
      </div>
    );
  }

  function renderEntries() {
    if (!state) {
      return <p className="text-muted-foreground text-sm">{t("loading")}</p>;
    }
    if (entries.length === 0) {
      return (
        <p className="rounded-md border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
          {t("list.empty")}
        </p>
      );
    }
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead>{t("list.colAddress")}</TableHead>
            <TableHead>{t("list.colNote")}</TableHead>
            <TableHead>{t("list.colExpires")}</TableHead>
            <TableHead className="w-[56px]" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {entries.map((entry) => (
            <TableRow key={entry.cidr}>
              <TableCell>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{entry.cidr}</code>
                {entry.internal ? (
                  <span className="ml-2 inline-flex items-center gap-1 rounded border border-amber-500/50 px-1.5 py-0.5 text-amber-700 dark:text-amber-600 text-xs">
                    <TriangleAlertIcon className="h-3 w-3" />
                    {t("list.internalBadge")}
                  </span>
                ) : null}
              </TableCell>
              <TableCell className="text-muted-foreground text-sm">{entry.note}</TableCell>
              <TableCell className="text-sm">
                {entry.expires ? (
                  <span className="inline-flex items-center gap-1">
                    <ClockIcon className="h-3 w-3 shrink-0 text-muted-foreground" />
                    {t("list.until", { at: new Date(entry.expires).toLocaleString() })}
                  </span>
                ) : (
                  <span className="text-muted-foreground">{t("list.forever")}</span>
                )}
              </TableCell>
              <TableCell>
                <Button
                  size="icon"
                  variant="ghost"
                  className="h-7 w-7 text-destructive hover:text-destructive"
                  disabled={saving}
                  aria-label={t("list.remove", { cidr: entry.cidr })}
                  onClick={() => void remove(entry)}
                >
                  <Trash2Icon className="h-3.5 w-3.5" />
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <RouterIcon className="h-5 w-5 shrink-0" />
        <div className="min-w-0 flex-1">
          <h1 className="font-semibold text-lg leading-tight">{t("title")}</h1>
          <p className="mt-0.5 text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button size="sm" variant="outline" asChild>
          <Link href="/system/audit">
            <HistoryIcon className="h-3.5 w-3.5" />
            {t("auditLink")}
          </Link>
        </Button>
      </div>

      {state && !state.listener ? (
        <Alert className="border-amber-500/40 bg-amber-500/5">
          <TriangleAlertIcon className="h-4 w-4" />
          <AlertTitle>{t("listenerOff.title")}</AlertTitle>
          <AlertDescription>{t.rich("listenerOff.body", { code })}</AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("how.title")}</CardTitle>
          <CardDescription>{t("how.desc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {renderForwarder()}
          <ol className="list-decimal space-y-1.5 pl-5">
            <li>{t.rich("how.step1", { code })}</li>
            <li>{t("how.step2")}</li>
            <li>{t.rich("how.step3", { code, scheme, port })}</li>
          </ol>
          <p className="text-muted-foreground text-xs leading-relaxed">{t("how.caution")}</p>
          <p className="flex items-center gap-1.5 text-xs">
            <ShieldCheckIcon className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
            {state?.client_ip ? t.rich("current.remote", { ip: state.client_ip, code }) : t("current.local")}
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("list.title")}</CardTitle>
          <CardDescription>{t("list.desc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_9rem_auto] sm:items-end"
            onSubmit={(event) => {
              event.preventDefault();
              void add(cidr, note, Number(ttl));
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="remote-access-cidr">{t("form.address")}</Label>
              <Input
                id="remote-access-cidr"
                value={cidr}
                onChange={(event) => setCidr(event.target.value)}
                placeholder={t("form.addressPlaceholder")}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="remote-access-note">{t("form.note")}</Label>
              <Input
                id="remote-access-note"
                value={note}
                onChange={(event) => setNote(event.target.value)}
                placeholder={t("form.notePlaceholder")}
                maxLength={80}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="remote-access-ttl">{t("form.ttl")}</Label>
              <Select value={ttl} onValueChange={setTtl}>
                <SelectTrigger id="remote-access-ttl" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {TTL_CHOICES.map(([value, key]) => (
                    <SelectItem key={value} value={value}>
                      {t(`form.${key}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button type="submit" disabled={saving || !state}>
              <PlusIcon className="h-4 w-4" />
              {t("form.add")}
            </Button>
          </form>
          <p className="text-muted-foreground text-xs">{t("form.hint")}</p>

          {renderEntries()}
          {entries.some((entry) => entry.internal) ? (
            <p className="text-amber-700 dark:text-amber-600 text-xs leading-relaxed">{t("list.internalNote")}</p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 space-y-0">
          <div className="min-w-60 flex-1 space-y-1.5">
            <CardTitle className="text-base">{t("denied.title")}</CardTitle>
            <CardDescription>{t("denied.desc")}</CardDescription>
          </div>
          <div className="flex shrink-0 gap-2">
            {denied.length > 0 ? (
              <Button size="sm" variant="outline" disabled={saving} onClick={() => void clearDenied()}>
                <Trash2Icon className="h-3.5 w-3.5" />
                {t("denied.clear")}
              </Button>
            ) : null}
            <Button size="sm" variant="outline" onClick={() => void load()}>
              <RefreshCwIcon className="h-3.5 w-3.5" />
              {t("denied.refresh")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {alerts ? (
            <div className="flex items-start gap-3 rounded-md border px-3 py-2">
              <Switch
                id="remote-access-alerts"
                className="mt-0.5"
                checked={alerts.enabled}
                disabled={saving}
                onCheckedChange={(checked) => void setAlerts(checked)}
              />
              <div className="min-w-0 flex-1 space-y-0.5">
                <Label htmlFor="remote-access-alerts">{t("alerts.label")}</Label>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {alerts.channels > 0
                    ? t("alerts.hint", { count: alerts.channels })
                    : t.rich("alerts.noChannels", {
                        link: (chunks) => (
                          <Link href="/system/notify" className="underline underline-offset-2">
                            {chunks}
                          </Link>
                        ),
                      })}
                </p>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="shrink-0"
                disabled={saving || alerts.channels === 0}
                onClick={() => void testAlerts()}
              >
                <SendIcon className="h-3.5 w-3.5" />
                {t("alerts.test")}
              </Button>
            </div>
          ) : null}
          {denied.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("denied.empty")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("denied.colAddress")}</TableHead>
                  <TableHead className="w-[90px] text-right">{t("denied.colCount")}</TableHead>
                  <TableHead>{t("denied.colLast")}</TableHead>
                  <TableHead className="w-[90px]" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {denied.map((item) => (
                  <TableRow key={item.ip}>
                    <TableCell>
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{item.ip}</code>
                      {item.internal ? (
                        <span className="ml-2 text-amber-700 dark:text-amber-600 text-xs">
                          {t("denied.internalBadge")}
                        </span>
                      ) : null}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{item.count}</TableCell>
                    <TableCell className="text-muted-foreground text-sm">
                      {new Date(item.last_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={saving}
                        onClick={() => void allowDenied(item.ip, item.internal === true)}
                      >
                        {t("denied.allow")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
