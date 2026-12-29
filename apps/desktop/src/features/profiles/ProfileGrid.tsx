import { Component, createRef, type ReactNode } from "react";
import { useUiStore } from "@/stores/uiStore";

type Props = {
  density: string;
  order: string;
  pins: ReadonlySet<string>;
  children: ReactNode;
  className: string;
};
type LayoutProps = Props & { expanded: boolean };
type Positions = Map<HTMLElement, DOMRect>;

function visibleCards(grid: HTMLElement): Positions {
  const positions: Positions = new Map();
  for (const card of grid.querySelectorAll<HTMLElement>(":scope > article")) {
    const rect = card.getBoundingClientRect();
    if (rect.top > window.innerHeight) break;
    if (rect.bottom > 0) positions.set(card, rect);
  }
  return positions;
}

const settle = "cubic-bezier(.22,1,.36,1)";
const home = "0px 0px";

function animateCard(
  card: HTMLElement, from: string, origin: DOMRect, rect: DOMRect,
  zoom: number, lifted: boolean, resize: boolean
) {
  if (lifted) {
    // Let neighbours clear the destination before crossing it. Scale the
    // whole lifted piece uniformly and keep only this card above the grid.
    return card.animate([
      { translate: from, scale: 1, zIndex: 3, easing: settle },
      { translate: from, scale: .7, zIndex: 3, offset: .22, easing: "cubic-bezier(.45,0,.25,1)" },
      { translate: home, scale: .7, zIndex: 3, offset: .78, easing: settle },
      { translate: home, scale: 1, zIndex: 3 },
    ], 380);
  }
  if (Math.abs(origin.top - rect.top) > rect.height / 2) {
    // A row wrap would sweep across unrelated names. Change rows while
    // transparent, then enter locally after the outgoing card has passed.
    return card.animate([
      { translate: from, opacity: 1 },
      { translate: from, opacity: 0, offset: .2 },
      { translate: "0px 6px", opacity: 0, offset: .62, easing: settle },
      { translate: home, opacity: 1 },
    ], resize ? 245 : 360);
  }
  if (resize && rect.width > origin.width) {
    // Reveal the new width without stretching glyphs or the avatar.
    const crop = (rect.width - origin.width) / zoom;
    return card.animate([
      { translate: from, clipPath: `inset(0 ${crop}px 0 0 round var(--radius-card))` },
      { translate: home, clipPath: "inset(0 0px 0 0 round var(--radius-card))" },
    ], { duration: 245, easing: settle });
  }
  return card.animate([{ translate: from }, { translate: home }], {
    duration: resize ? 245 : 210, easing: settle,
  });
}

// Take the *current* geometry before React moves existing nodes. Interruptions
// start at the painted position, including a partially completed animation.
class GridLayout extends Component<LayoutProps, object, Positions | null> {
  root = createRef<HTMLDivElement>();
  moving = new Map<HTMLElement, Animation>();

  getSnapshotBeforeUpdate(previous: LayoutProps) {
    if (!this.root.current || !this.root.current.animate ||
        (previous.order === this.props.order && previous.expanded === this.props.expanded &&
         previous.density === this.props.density) ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches) return null;
    return visibleCards(this.root.current);
  }

  componentDidUpdate(previous: LayoutProps, _: object, before?: Positions | null) {
    if (!before || !this.root.current) return;
    for (const animation of this.moving.values()) animation.cancel();
    this.moving.clear();
    const after = visibleCards(this.root.current);
    for (const [card, rect] of after) {
      const origin = before.get(card);
      if (!origin) continue;
      const x = origin.left - rect.left;
      const y = origin.top - rect.top;
      const zoom = rect.width / card.offsetWidth;
      if (!zoom || Math.hypot(x, y) < 2) continue;
      const id = card.dataset.profileId!;
      const lifted = previous.pins.has(id) !== this.props.pins.has(id);
      const from = (x / zoom) + "px " + (y / zoom) + "px";
      const resize = previous.expanded !== this.props.expanded;
      const animation = animateCard(card, from, origin, rect, zoom, lifted, resize);
      this.moving.set(card, animation);
      animation.onfinish = () => {
        if (this.moving.get(card) === animation) this.moving.delete(card);
      };
    }
  }

  componentWillUnmount() {
    for (const animation of this.moving.values()) animation.cancel();
  }

  render() {
    return (
      <div ref={this.root} data-testid="profiles-card-grid" data-density={this.props.density}
        className={this.props.className}>
        {this.props.children}
      </div>
    );
  }
}

export function ProfileGrid(props: Props) {
  const expanded = useUiStore(s => s.sidebarExpanded);
  return <GridLayout {...props} expanded={expanded} />;
}
