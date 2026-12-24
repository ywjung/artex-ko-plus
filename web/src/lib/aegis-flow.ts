import { findingsHref } from "./finding-link.ts";

// How far the open findings have come from diagnosis to improved detection, and what
// to do next. The counts come from the overview (db/aegis.go), and each opens the list
// of exactly the findings it counts.

export interface AegisFlow {
  open: number; // findings still to be handled
  reproduced: number;
  checked: number; // a run was compared with its logs, and still holds
  manual: number; // only written down by hand
  missed: number; // checked or written down, and the defense did not notice
  recurred: number; // closed, then reproduced by a retest and open again
  conflict: number; // reproduced by a retest though someone decided otherwise
  overdue: number; // past the deadline
  regressed: number; // the defense missed what an earlier run showed it noticed
}

export interface FlowInput {
  tasks: number;
  sources: number; // enabled log connections
  flow: AegisFlow;
}

export type FlowTodo = "startTask" | "reproduce" | "connect" | "check" | "improve";
export type FlowNote = "overdue" | "recurred" | "conflict" | "manual" | "regressed";

export interface FlowStep {
  step: "attack" | "defend" | "improve";
  done: number;
  total: number;
  /** What this step still needs; absent when nothing is left. */
  todo?: { key: FlowTodo; count: number; href: string };
  /** What else to know of it, only what there is. */
  notes: { key: FlowNote; count: number; href: string }[];
}

export const purpleHref = (filter: "unchecked" | "missed" | "manual" | "regressed") =>
  `/function/purple/?filter=${filter}`;

export function flowSteps({ tasks, sources, flow }: FlowInput): FlowStep[] {
  const unproven = flow.open - flow.reproduced;
  const unchecked = flow.open - flow.checked - flow.manual;
  const notes = (all: FlowStep["notes"]) => all.filter(({ count }) => count > 0);
  const attack: FlowStep = {
    step: "attack",
    done: flow.reproduced,
    total: flow.open,
    notes: notes([
      { key: "overdue", count: flow.overdue, href: findingsHref({ due: "overdue" }) },
      { key: "recurred", count: flow.recurred, href: findingsHref({ retestFlag: "recurred" }) },
      { key: "conflict", count: flow.conflict, href: findingsHref({ retestFlag: "conflict" }) },
    ]),
  };
  if (tasks === 0 && flow.open === 0) attack.todo = { key: "startTask", count: 0, href: "/function/tasks/" };
  else if (unproven > 0)
    attack.todo = {
      key: "reproduce",
      count: unproven,
      href: findingsHref({ status: "open", confidence: "unproven" }),
    };

  const defend: FlowStep = {
    step: "defend",
    done: flow.checked,
    total: flow.open,
    notes: notes([{ key: "manual", count: flow.manual, href: purpleHref("manual") }]),
  };
  if (unchecked > 0)
    defend.todo =
      sources === 0
        ? { key: "connect", count: unchecked, href: "/function/purple/sources/" }
        : { key: "check", count: unchecked, href: purpleHref("unchecked") };

  const judged = flow.checked + flow.manual;
  const improve: FlowStep = {
    step: "improve",
    done: judged - flow.missed,
    total: judged,
    notes: notes([{ key: "regressed", count: flow.regressed, href: purpleHref("regressed") }]),
  };
  if (flow.missed > 0) improve.todo = { key: "improve", count: flow.missed, href: purpleHref("missed") };
  return [attack, defend, improve];
}
