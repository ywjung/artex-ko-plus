"use client";

import * as React from "react";

import { KeyRoundIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { hidesPassword } from "@/lib/test-account";
import type { TaskAccount, TaskAccountInput } from "@/lib/types";

const MAX_ACCOUNTS = 10;

// What the list and the form need to know of an account, saved or not yet.
type Shown = Pick<TaskAccount, "label" | "username" | "login_url" | "note" | "has_password" | "has_totp"> & {
  unreadable?: boolean;
  password_unhidden?: boolean;
};

// A secret, such as the password: kept as it is when left empty, or cleared.
function SecretField({
  id,
  label,
  hint,
  saved,
  value,
  onChange,
  cleared,
  onClearedChange,
  disabled,
}: {
  id: string;
  label: string;
  hint?: string;
  saved: boolean;
  value: string;
  onChange: (value: string) => void;
  cleared: boolean;
  onClearedChange: (cleared: boolean) => void;
  disabled: boolean;
}) {
  const t = useTranslations("taskAccounts");
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        type="password"
        autoComplete="new-password"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={saved && !cleared ? t("saved") : undefined}
        disabled={disabled || cleared}
      />
      {saved ? (
        <label htmlFor={`${id}-clear`} className="flex items-center gap-2 text-sm">
          <Checkbox
            id={`${id}-clear`}
            checked={cleared}
            onCheckedChange={(on) => onClearedChange(on === true)}
            disabled={disabled}
          />
          {t("clear", { label })}
        </label>
      ) : null}
      {hint ? <FieldDescription>{hint}</FieldDescription> : null}
    </Field>
  );
}

// Mounted only while it is open; it stays open, with what was written, when the account
// could not be saved.
function AccountDialog({
  account,
  onSave,
  onClose,
}: {
  account?: Shown;
  onSave: (input: TaskAccountInput) => Promise<unknown> | undefined;
  onClose: () => void;
}) {
  const t = useTranslations("taskAccounts");
  const id = React.useId();
  const [label, setLabel] = React.useState(account?.label ?? "");
  const [username, setUsername] = React.useState(account?.username ?? "");
  const [loginURL, setLoginURL] = React.useState(account?.login_url ?? "");
  const [note, setNote] = React.useState(account?.note ?? "");
  const [password, setPassword] = React.useState("");
  const [totp, setTOTP] = React.useState("");
  const [noPassword, setNoPassword] = React.useState(false);
  const [noTOTP, setNoTOTP] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const ready = label.trim() !== "" && username.trim() !== "";
  // What is not sent stays as it is saved.
  const secret = (value: string, cleared: boolean) => (cleared ? "" : value || undefined);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    event.stopPropagation();
    if (!ready || busy) return;
    setBusy(true);
    setError("");
    try {
      await onSave({
        label: label.trim(),
        username: username.trim(),
        login_url: loginURL.trim(),
        note: note.trim(),
        password: secret(password, noPassword),
        totp: secret(totp.trim(), noTOTP),
      });
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto">
        <form onSubmit={submit} className="contents" autoComplete="off">
          <DialogHeader>
            <DialogTitle>{account ? t("editTitle") : t("addTitle")}</DialogTitle>
            <DialogDescription>{t("about")}</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor={`${id}-label`}>{t("label")}</FieldLabel>
              <Input
                id={`${id}-label`}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder={t("labelPlaceholder")}
                maxLength={60}
                required
                disabled={busy}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${id}-username`}>{t("username")}</FieldLabel>
              <Input
                id={`${id}-username`}
                autoComplete="off"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                maxLength={200}
                required
                disabled={busy}
              />
            </Field>
            <SecretField
              id={`${id}-password`}
              label={t("password")}
              hint={password && !hidesPassword(password) ? t("unhiddenHint") : undefined}
              saved={account?.has_password ?? false}
              value={password}
              onChange={setPassword}
              cleared={noPassword}
              onClearedChange={setNoPassword}
              disabled={busy}
            />
            <SecretField
              id={`${id}-totp`}
              label={t("totp")}
              hint={t("totpHint")}
              saved={account?.has_totp ?? false}
              value={totp}
              onChange={setTOTP}
              cleared={noTOTP}
              onClearedChange={setNoTOTP}
              disabled={busy}
            />
            <Field>
              <FieldLabel htmlFor={`${id}-url`}>{t("loginURL")}</FieldLabel>
              <Input
                id={`${id}-url`}
                type="url"
                value={loginURL}
                onChange={(e) => setLoginURL(e.target.value)}
                placeholder="https://example.com/login"
                maxLength={500}
                disabled={busy}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${id}-note`}>{t("note")}</FieldLabel>
              <Input
                id={`${id}-note`}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder={t("notePlaceholder")}
                maxLength={500}
                disabled={busy}
              />
              <FieldDescription>{t("noteHint")}</FieldDescription>
            </Field>
          </FieldGroup>
          {error ? (
            <p role="alert" className="text-destructive text-sm">
              {error}
            </p>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
              {t("cancel")}
            </Button>
            <Button type="submit" disabled={!ready || busy}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              {t("save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function AccountRow({ account, onEdit, onRemove }: { account: Shown; onEdit: () => void; onRemove: () => void }) {
  const t = useTranslations("taskAccounts");
  return (
    <li className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium break-all">{account.label}</span>
          <code className="bg-muted rounded px-1.5 py-0.5 text-xs break-all">{account.username}</code>
          {account.has_password ? <Badge variant="secondary">{t("password")}</Badge> : null}
          {account.has_totp ? <Badge variant="secondary">{t("code")}</Badge> : null}
          {account.unreadable ? <Badge variant="destructive">{t("unreadable")}</Badge> : null}
        </div>
        {account.unreadable ? <p className="text-destructive text-xs">{t("unreadableHint")}</p> : null}
        {account.password_unhidden ? <p className="text-muted-foreground text-xs">{t("unhiddenHint")}</p> : null}
        {account.login_url || account.note ? (
          <p className="text-muted-foreground text-xs break-all">
            {[account.login_url, account.note].filter(Boolean).join(" · ")}
          </p>
        ) : null}
      </div>
      <Button
        type="button"
        size="icon"
        variant="ghost"
        className="size-7 shrink-0"
        aria-label={t("edit", { label: account.label })}
        onClick={onEdit}
      >
        <PencilIcon className="size-3.5" />
      </Button>
      <Button
        type="button"
        size="icon"
        variant="ghost"
        className="text-destructive hover:text-destructive size-7 shrink-0"
        aria-label={t("remove", { label: account.label })}
        onClick={onRemove}
      >
        <Trash2Icon className="size-3.5" />
      </Button>
    </li>
  );
}

// The accounts of a task that is not made yet: they are sent when it is.
export function TaskAccountsEditor({
  value,
  onChange,
}: {
  value: TaskAccountInput[];
  onChange: (accounts: TaskAccountInput[]) => void;
}) {
  const t = useTranslations("taskAccounts");
  const [editing, setEditing] = React.useState<number | "new" | null>(null);
  const shown = value.map((a) => ({
    ...a,
    has_password: !!a.password,
    has_totp: !!a.totp,
    password_unhidden: !!a.password && !hidesPassword(a.password),
  }));

  function save(input: TaskAccountInput) {
    if (editing === "new") {
      onChange([...value, input]);
      return undefined;
    }
    onChange(
      value.map((old, i) =>
        i === editing ? { ...input, password: input.password ?? old.password, totp: input.totp ?? old.totp } : old,
      ),
    );
    return undefined;
  }

  return (
    <div className="grid gap-2">
      {shown.length > 0 ? (
        <ul aria-label={t("title")} className="grid gap-1.5">
          {shown.map((account, i) => (
            <AccountRow
              // biome-ignore lint/suspicious/noArrayIndexKey: an account not saved yet has no id
              key={i}
              account={account}
              onEdit={() => setEditing(i)}
              onRemove={() => onChange(value.filter((_, at) => at !== i))}
            />
          ))}
        </ul>
      ) : null}
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="w-fit"
        disabled={value.length >= MAX_ACCOUNTS}
        onClick={() => setEditing("new")}
      >
        <PlusIcon /> {t("add")}
      </Button>
      {editing !== null ? (
        <AccountDialog
          account={editing === "new" ? undefined : shown[editing]}
          onSave={save}
          onClose={() => setEditing(null)}
        />
      ) : null}
    </div>
  );
}

// The accounts of a task that is there: a change counts from the agents' next step.
export function TaskAccountsCard({ taskId }: { taskId: string }) {
  const t = useTranslations("taskAccounts");
  const [accounts, setAccounts] = React.useState<TaskAccount[]>();
  const [error, setError] = React.useState("");
  const [editing, setEditing] = React.useState<TaskAccount | "new" | null>(null);
  const [removing, setRemoving] = React.useState<TaskAccount | null>(null);

  const load = React.useCallback(async () => {
    try {
      setAccounts(await api.taskAccounts(taskId));
      setError("");
    } catch (e) {
      setError(t("loadFailed", { error: (e as Error).message }));
    }
  }, [taskId, t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save(input: TaskAccountInput) {
    if (editing === "new") await api.addTaskAccount(taskId, input);
    else if (editing) await api.updateTaskAccount(taskId, editing.id, input);
    await load();
  }

  async function remove() {
    if (!removing) return;
    try {
      await api.deleteTaskAccount(taskId, removing.id);
      await load();
    } catch (e) {
      setError(t("removeFailed", { error: (e as Error).message }));
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4 text-violet-500" /> {t("title")}
        </CardTitle>
        <CardDescription>{t("about")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {error ? (
          <p role="alert" className="text-destructive text-sm">
            {error}
          </p>
        ) : null}
        {accounts && accounts.length > 0 ? (
          <ul aria-label={t("title")} className="grid gap-1.5">
            {accounts.map((account) => (
              <AccountRow
                key={account.id}
                account={account}
                onEdit={() => setEditing(account)}
                onRemove={() => setRemoving(account)}
              />
            ))}
          </ul>
        ) : null}
        {accounts?.length === 0 ? <p className="text-muted-foreground text-sm">{t("empty")}</p> : null}
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="w-fit"
          disabled={!accounts || accounts.length >= MAX_ACCOUNTS}
          onClick={() => setEditing("new")}
        >
          <PlusIcon /> {t("add")}
        </Button>
      </CardContent>
      {editing ? (
        <AccountDialog
          account={editing === "new" ? undefined : editing}
          onSave={save}
          onClose={() => setEditing(null)}
        />
      ) : null}
      <AlertDialog open={removing !== null} onOpenChange={(open) => !open && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("removeTitle", { label: removing?.label ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{t("removeDescription")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void remove()}>
              {t("removeConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
