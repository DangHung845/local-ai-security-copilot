import type { ChatResponse } from "./types";

const LABEL = { allow: "ALLOW", redirect: "REDIRECT", deny: "DENY" } as const;

export function PolicyBadge({ meta }: { meta: ChatResponse }) {
  return (
    <div className={`policy policy-${meta.decision}`} data-testid="policy">
      <span className="badge">{LABEL[meta.decision] ?? meta.decision}</span>
      {meta.policy_reason && <span className="reason">{meta.policy_reason}</span>}
      {meta.policy_category && <span className="cat">({meta.policy_category})</span>}
      {meta.hitl_required && <span className="hitl">cần xác nhận của bạn</span>}
    </div>
  );
}
