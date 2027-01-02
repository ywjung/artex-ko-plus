"use client";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { api, HttpError } from "@/lib/api";
import { auth } from "@/lib/auth";
import { keepHuntingDraft } from "@/lib/hunting-draft";

function leave() {
  auth.forget();
  keepHuntingDraft(null);
  // 하드 이동: 화면이 메모리에 들고 있던 내용까지 버린다.
  window.location.href = "/login";
}

/** 사용자 메뉴의 로그아웃 동작. logoutAll 은 서버에서 발급된 로그인을 모두 끊는다. */
export function useLogout() {
  const t = useTranslations("userMenu");

  // 로그인 쿠키는 서버만 지울 수 있다. 지우지 못했는데 나간 것처럼 보이면 안 된다.
  function logout() {
    api
      .logout()
      .then(leave)
      .catch((err) => toast.error(t("logoutFailed", { msg: (err as Error).message })));
  }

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
        toast.error(t("logoutFailed", { msg: (err as Error).message }));
      });
  }

  return { logout, logoutAll };
}
