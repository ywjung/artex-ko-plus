"use client";

import { useEffect } from "react";

import { useRouter } from "next/navigation";

// The browser moves on, not redirect(): the static export turns that into an error page
// without the boot script, and the dashboard was then drawn in the default look instead
// of the chosen theme and layout.
export default function Home() {
  const router = useRouter();
  useEffect(() => router.replace("/dashboard"), [router]);
  return null;
}
