"use client";

import { ScreenError } from "@/components/screen-error";

// For the pages without a menu, and for a menu that failed itself.
export default function RootError({ error }: { error: Error }) {
  return (
    <main>
      <ScreenError error={error} />
    </main>
  );
}
