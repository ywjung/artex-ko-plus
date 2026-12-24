// How far the open findings have come from diagnosis to improved detection, and what
// to do next. The counts come from the overview (db/aegis.go).

export interface AegisFlow {
  open: number; // findings still to be handled
  reproduced: number;
  checked: number; // compared with the logs or the defense, still valid
  missed: number; // checked, and the defense did not notice
}

export interface FlowInput {
  tasks: number;
  sources: number; // enabled log connections
  flow: AegisFlow;
}

export type FlowTodo = "startTask" | "reproduce" | "connect" | "check" | "improve";

export interface FlowStep {
  step: "attack" | "defend" | "improve";
  done: number;
  total: number;
  /** What this step still needs; absent when nothing is left. */
  todo?: { key: FlowTodo; count: number; href: string };
}

export function flowSteps({ tasks, sources, flow }: FlowInput): FlowStep[] {
  const unproven = flow.open - flow.reproduced;
  const unchecked = flow.open - flow.checked;
  const attack: FlowStep = { step: "attack", done: flow.reproduced, total: flow.open };
  if (tasks === 0 && flow.open === 0) attack.todo = { key: "startTask", count: 0, href: "/function/tasks/" };
  else if (unproven > 0) attack.todo = { key: "reproduce", count: unproven, href: "/function/findings/" };

  const defend: FlowStep = { step: "defend", done: flow.checked, total: flow.open };
  if (unchecked > 0)
    defend.todo =
      sources === 0
        ? { key: "connect", count: unchecked, href: "/function/purple/sources/" }
        : { key: "check", count: unchecked, href: "/function/purple/" };

  const improve: FlowStep = { step: "improve", done: flow.checked - flow.missed, total: flow.checked };
  if (flow.missed > 0) improve.todo = { key: "improve", count: flow.missed, href: "/closed-loop/" };
  return [attack, defend, improve];
}
