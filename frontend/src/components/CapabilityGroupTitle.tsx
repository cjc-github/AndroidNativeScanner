import { ChevronSvg } from "./common";

export function CapabilityGroupTitle({
  name,
  count,
  open,
  onToggle,
  allLabel,
  onAll,
}: {
  name: string;
  count: string | number;
  open: boolean;
  onToggle: () => void;
  allLabel?: string;
  onAll?: () => void;
}) {
  return (
    <div
      className="domain-head"
      onClick={(e) => {
        if ((e.target as HTMLElement).closest(".g-all")) return;
        onToggle();
      }}
    >
      <button type="button" className="tw" aria-label={"展开或收起 " + name} aria-expanded={open}>
        <ChevronSvg />
      </button>
      <span className="g-name">{name}</span>
      <span className="g-count">{count}</span>
      {onAll && (
        <button
          type="button"
          className="g-all"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            onAll();
          }}
        >
          {allLabel || "全选"}
        </button>
      )}
    </div>
  );
}
