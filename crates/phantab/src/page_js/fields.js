() => {
  // Read through the prototypes: markup such as <img name=querySelectorAll> shadows a document's own.
  const get = (p, k) => Object.getOwnPropertyDescriptor(p, k).get, own = r => r instanceof Document ? Document.prototype : ShadowRoot.prototype;
  const qsa = (r, s) => (r instanceof Document ? Document.prototype : DocumentFragment.prototype).querySelectorAll.call(r, s);
  const rootOf = Node.prototype.getRootNode, parentOf = get(Node.prototype, 'parentNode'), holds = Node.prototype.contains, is = Element.prototype.matches;
  const boxOf = Element.prototype.getBoundingClientRect, attr = Element.prototype.getAttribute, shadowOf = get(Element.prototype, 'shadowRoot');
  const editable = get(HTMLElement.prototype, 'isContentEditable'), typeOf = get(HTMLInputElement.prototype, 'type');
  const say = (e, k) => (attr.call(e, k) || '').toLowerCase();
  const NUMBERS = ['number', 'date', 'datetime-local', 'month', 'time', 'week'], WORDS = ['text', 'search', 'email', 'url', 'tel', 'password'];
  const field = e => {
    if (e instanceof HTMLInputElement) return [...NUMBERS, ...WORDS].includes(typeOf.call(e)) && is.call(e, ':read-write');
    if (e instanceof HTMLTextAreaElement) return is.call(e, ':read-write');
    // The outermost element of an editable part.
    return e instanceof HTMLElement && editable.call(e) && !(parentOf.call(e) instanceof HTMLElement && editable.call(parentOf.call(e)));
  };
  const usable = e => field(e) && say(e, 'inputmode') !== 'none';
  const kind = e => {
    const type = e instanceof HTMLInputElement ? typeOf.call(e) : 'text', mode = say(e, 'inputmode'), fill = say(e, 'autocomplete');
    if (type === 'password') return 'password';
    if (fill.includes('one-time-code') || type !== 'email' && /(^|[^a-z])(otp|totp|2fa|mfa|passcode)([^a-z]|$)|one.?time|verification.?code/.test(say(e, 'name') + ' ' + say(e, 'id'))) return 'code';
    if (NUMBERS.includes(type) || mode === 'numeric' || mode === 'decimal') return 'number';
    if (type === 'email' || mode === 'email' || /(^| )(email|username)( |$)/.test(fill)) return 'email';
    return ['tel', 'url', 'search'].find(k => k === type || k === mode) || 'text';
  };
  // Nothing but digits goes in, so a keyboard without letters will do.
  const digits = e => say(e, 'inputmode') === 'numeric' || e instanceof HTMLInputElement && ['tel', ...NUMBERS.slice(1)].includes(typeOf.call(e));
  const round = b => [b.left, b.top, b.width, b.height].map(Math.round);
  const inView = b => b.width >= 4 && b.height >= 4 && b.right > 0 && b.bottom > 0 && b.left < innerWidth && b.top < innerHeight;
  // On top in the window: a tap on its middle, or near one of its ends, lands on it.
  const onTop = (e, b) => {
    const root = rootOf.call(e), left = Math.max(b.left, 0), right = Math.min(b.right, innerWidth), y = (Math.max(b.top, 0) + Math.min(b.bottom, innerHeight)) / 2;
    if (!(root instanceof Document || root instanceof ShadowRoot)) return false;
    return [.5, .15, .85].some(part => {
      const hit = own(root).elementFromPoint.call(root, left + (right - left) * part, y);
      return !!hit && (holds.call(e, hit) || holds.call(hit, e) || labels(e).some(l => holds.call(l, hit)));
    });
  };
  const labels = e => e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement ? [...(get(e instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype, 'labels').call(e) || [])] : [];
  let active = get(Document.prototype, 'activeElement').call(document);
  for (let inner; active && shadowOf.call(active) && (inner = get(ShadowRoot.prototype, 'activeElement').call(shadowOf.call(active)));) active = inner;
  while (active instanceof HTMLElement && editable.call(active) && !field(active) && parentOf.call(active) instanceof HTMLElement) active = parentOf.call(active);
  const roots = [document], fields = [];
  let focus = active instanceof HTMLIFrameElement || active instanceof HTMLFrameElement ? 'frame' : active && usable(active) ? 'field' : '';
  for (let i = 0; i < roots.length && i < 500; i++) for (const e of qsa(roots[i], '*')) {
    const shadow = shadowOf.call(e);
    if (shadow) roots.push(shadow);
    if (fields.length >= 60 || !(e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement || e === active || attr.call(e, 'contenteditable') !== null) || !usable(e)) continue;
    const b = boxOf.call(e);
    if (!inView(b) || !Element.prototype.checkVisibility.call(e, { visibilityProperty: true }) || !onTop(e, b)) continue;
    const near = labels(e).slice(0, 2).map(l => boxOf.call(l)).filter(inView).map(round);
    fields.push({ box: round(b), kind: kind(e), ...(digits(e) ? { digits: true } : {}), ...(near.length ? { near } : {}), ...(e instanceof HTMLInputElement ? {} : { lines: true }), ...(e === active ? { focus: true } : {}) });
  }
  return { fields, focus, view: [innerWidth, innerHeight] };
}