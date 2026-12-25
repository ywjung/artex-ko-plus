"use client";

import { ScreenError } from "@/components/screen-error";

// Beside the menu, which stays.
export default function MainError({ error }: { error: Error }) {
  return <ScreenError error={error} />;
}
