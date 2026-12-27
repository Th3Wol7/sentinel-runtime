import { makeStyles, tokens, shorthands, Caption1 } from "@fluentui/react-components";

export type RibbonCommand = { id: string; label: string; icon: JSX.Element; onClick: () => void; active?: boolean };
export type RibbonGroup = { label: string; commands: RibbonCommand[] };
export type RibbonTab = { id: string; label: string; groups: RibbonGroup[] };

const useStyles = makeStyles({
  tabs: {
    display: "flex", gap: tokens.spacingHorizontalXS, ...shorthands.padding("0", tokens.spacingHorizontalM),
    backgroundColor: tokens.colorNeutralBackground1, ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2),
  },
  tab: {
    ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM),
    border: "none", backgroundColor: "transparent", cursor: "pointer", color: tokens.colorNeutralForeground2,
    fontSize: tokens.fontSizeBase300, fontWeight: tokens.fontWeightMedium, borderBottom: "2px solid transparent",
  },
  tabActive: { color: tokens.colorBrandForeground1, borderBottomColor: tokens.colorBrandStroke1, fontWeight: tokens.fontWeightSemibold },
  surface: {
    display: "flex", alignItems: "stretch", gap: tokens.spacingHorizontalS,
    ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM),
    backgroundColor: tokens.colorNeutralBackground2, ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2),
    overflowX: "auto", minHeight: "76px",
  },
  group: { display: "flex", flexDirection: "column", alignItems: "center", ...shorthands.padding("0", tokens.spacingHorizontalS), ...shorthands.borderRight("1px", "solid", tokens.colorNeutralStroke2) },
  groupCmds: { display: "flex", gap: "2px", flex: 1, alignItems: "flex-start" },
  groupLabel: { color: tokens.colorNeutralForeground3, marginTop: tokens.spacingVerticalXS, fontSize: tokens.fontSizeBase100 },
  cmd: {
    display: "flex", flexDirection: "column", alignItems: "center", gap: tokens.spacingVerticalXS, minWidth: "62px", maxWidth: "88px",
    ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalXS), border: "none", backgroundColor: "transparent",
    cursor: "pointer", borderRadius: tokens.borderRadiusMedium, color: tokens.colorNeutralForeground1,
    ":hover": { backgroundColor: tokens.colorNeutralBackground1Hover },
  },
  cmdActive: { backgroundColor: tokens.colorBrandBackground2, color: tokens.colorBrandForeground1 },
  cmdIcon: { display: "flex", alignItems: "center", justifyContent: "center", height: "24px", "& svg": { width: "24px", height: "24px" } },
  cmdLabel: { fontSize: tokens.fontSizeBase200, textAlign: "center", lineHeight: tokens.lineHeightBase200 },
});

export function Ribbon({ tabs, activeTabId, onActiveTab }: {
  tabs: RibbonTab[]; activeTabId: string; onActiveTab: (id: string) => void;
}) {
  const styles = useStyles();
  const active = tabs.find((t) => t.id === activeTabId) || tabs[0];

  return (
    <div>
      <div className={styles.tabs} role="tablist" aria-label="Ribbon">
        {tabs.map((t) => (
          <button key={t.id} role="tab" aria-selected={t.id === active.id}
                  className={`${styles.tab} ${t.id === active.id ? styles.tabActive : ""}`}
                  onClick={() => onActiveTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>
      <div className={styles.surface}>
        {active.groups.map((g, gi) => (
          <div key={gi} className={styles.group}>
            <div className={styles.groupCmds}>
              {g.commands.map((c) => (
                <button key={c.id} className={`${styles.cmd} ${c.active ? styles.cmdActive : ""}`} onClick={c.onClick} title={c.label}>
                  <span className={styles.cmdIcon}>{c.icon}</span>
                  <span className={styles.cmdLabel}>{c.label}</span>
                </button>
              ))}
            </div>
            <Caption1 className={styles.groupLabel}>{g.label}</Caption1>
          </div>
        ))}
      </div>
    </div>
  );
}
