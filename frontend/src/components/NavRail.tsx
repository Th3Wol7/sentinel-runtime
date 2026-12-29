import { Navigation20Regular, Shield20Filled } from "@fluentui/react-icons";

export type NavItem = { id: string; label: string; icon: React.JSX.Element };
export type NavGroup = { label: string; items: NavItem[] };

// Left navigation rail. Purely presentational: the parent owns the active view
// and collapse state, so navigation stays a single source of truth in App.
export function NavRail({
  groups, foot, active, collapsed, onNavigate, onToggleCollapse,
}: {
  groups: NavGroup[];
  foot: NavItem[];
  active: string;
  collapsed: boolean;
  onNavigate: (id: string) => void;
  onToggleCollapse: () => void;
}) {
  const item = (it: NavItem) => (
    <button
      key={it.id}
      className={`rail-item ${active === it.id ? "on" : ""}`}
      onClick={() => onNavigate(it.id)}
      title={collapsed ? it.label : undefined}
      aria-current={active === it.id ? "page" : undefined}
    >
      <span className="ri-icon">{it.icon}</span>
      <span className="ri-label">{it.label}</span>
    </button>
  );

  return (
    <nav className={`rail ${collapsed ? "collapsed" : ""}`} aria-label="Primary">
      <div className="rail-brand">
        <span className="rail-mark"><Shield20Filled /></span>
        <span className="rail-name">Sentinel Runtime</span>
      </div>
      <div className="rail-nav">
        {groups.map((g) => (
          <div className="rail-group" key={g.label}>
            <div className="rail-group-label">{g.label}</div>
            {g.items.map(item)}
          </div>
        ))}
      </div>
      <div className="rail-foot">
        {foot.map(item)}
        <button className="rail-item" onClick={onToggleCollapse}
                title={collapsed ? "Expand navigation" : "Collapse navigation"}
                aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}>
          <span className="ri-icon"><Navigation20Regular /></span>
          <span className="ri-label">Collapse</span>
        </button>
      </div>
    </nav>
  );
}
