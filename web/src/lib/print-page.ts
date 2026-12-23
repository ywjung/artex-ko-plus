const FRAME_ID = "print-page";

// printPage prints a page of its own from a hidden frame; the browser's print
// dialog also saves it as PDF. The page may hold logged values, so the frame
// runs no script; it stays until the next page, as the print dialog may still
// be reading it.
export function printPage(html: string, title: string) {
  dropPrintPage();
  const frame = document.createElement("iframe");
  frame.id = FRAME_ID;
  frame.title = title;
  frame.setAttribute("sandbox", "allow-same-origin allow-modals");
  frame.setAttribute("aria-hidden", "true");
  frame.tabIndex = -1;
  Object.assign(frame.style, { position: "fixed", right: "0", bottom: "0", width: "0", height: "0", border: "0" });
  frame.addEventListener("load", () => {
    frame.contentWindow?.focus();
    frame.contentWindow?.print();
  });
  frame.srcdoc = html;
  document.body.append(frame);
}

export function dropPrintPage() {
  document.getElementById(FRAME_ID)?.remove();
}
