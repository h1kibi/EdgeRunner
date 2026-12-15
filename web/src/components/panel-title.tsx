import { sidebarTitles } from "@/navigation/sidebar/titles";

type PanelTitleProps = {
  module: keyof typeof sidebarTitles;
  compact?: boolean;
};

export function PanelTitle({ module, compact }: PanelTitleProps) {
  return (
    <h1 className="panel-title" data-compact={compact}>
      <span className="panel-mark" aria-hidden="true" />
      {sidebarTitles[module]}
    </h1>
  );
}
