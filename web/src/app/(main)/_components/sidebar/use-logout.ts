"use client";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { api, HttpError } from "@/lib/api";
import { auth } from "@/lib/auth";

function leave() {
  auth.clearToken();
  // 하드 이동: 지운 cookie 로 새 요청을 보내야 /login 이 그대로 열린다.
  window.location.href = "/login";
}

/** 사용자 메뉴의 로그아웃 동작. logoutAll 은 서버에서 발급된 로그인을 모두 끊는다. */
export function useLogout() {
  const t = useTranslations("userMenu");

  function logoutAll() {
    if (!window.confirm(t("logoutAllConfirm"))) return;
    api
      .logoutAll()
      .then(leave)
      .catch((err) => {
        // 이 브라우저의 로그인이 이미 끊긴 경우다. 남은 것만 지우고 나간다.
        if (err instanceof HttpError && err.status === 401) {
          leave();
          return;
        }
        toast.error(t("logoutAllFailed", { msg: (err as Error).message }));
      });
  }

  return { logout: leave, logoutAll };
}
