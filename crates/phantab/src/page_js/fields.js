() => {
  // Read through the prototypes: markup such as <img name=querySelectorAll> shadows a document's own.
  const get = (p, k) => Object.getOwnPropertyDescriptor(p, k).get, own = r => r instanceof Document ? Document.prototype : ShadowRoot.prototype;
  const qsa = (r, s) => (r instanceof Document ? Document.prototype : DocumentFragment.prototype).querySelectorAll.call(r, s);
  const rootOf = Node.prototype.getRootNode, parentOf = get(Node.prototype, 'parentNode'), holds = Node.prototype.contains, is = Element.prototype.matches, closest = Element.prototype.closest;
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
  const named = e => say(e, 'name') + ' ' + say(e, 'id');
  // A payment card's: what is asked of it is no sign-in, whatever its name says of a code.
  const card = e => /(^| )cc-/.test(say(e, 'autocomplete')) || /(^|[^a-z])(cc|cvv|cvc|csc)([^a-z]|$)|card|credit/.test(named(e));
  const seen = e => say(e, 'aria-label') + ' ' + say(e, 'placeholder');
  // For looking something up, which no page waits for.
  const searches = e => say(e, 'role') === 'searchbox' || !!closest.call(e, 'search,[role=search]') || [say(e, 'name'), say(e, 'id')].includes('q')
    || /(?<!re)search|query|filter|(^|[^a-z])((find|look.?up)(?!.*(my |your |account|user))|(go|jump).?to)([^a-z]|$)/.test(named(e) + ' ' + seen(e));
  // Nor does one wait for an address for its newsletter, or for what else is in its footer. A password or a code it does.
  const aside = e => {
    if (kind(e) === 'password' || kind(e) === 'code') return false;
    const form = closest.call(e, 'form'), about = form ? ['id', 'name', 'class', 'action', 'aria-label'].map(k => say(form, k)).join(' ') : '';
    return !!closest.call(e, 'footer,[role=contentinfo]') || /newsletter|subscribe(?!r)|mailing.?list/.test(named(e) + ' ' + seen(e) + ' ' + about);
  };
  const kind = e => {
    const type = e instanceof HTMLInputElement ? typeOf.call(e) : 'text', mode = say(e, 'inputmode'), fill = say(e, 'autocomplete');
    if (type === 'password') return 'password';
    if (fill.includes('one-time-code') || type !== 'email' && !card(e) && /(^|[^a-z])(otp|totp|2fa|mfa|passcode)([^a-z]|$)|one.?time|verification.?code/.test(named(e))) return 'code';
    if (NUMBERS.includes(type) || mode === 'numeric' || mode === 'decimal') return 'number';
    if (type === 'email' || mode === 'email' || /(^| )(email|username)( |$)/.test(fill)) return 'email';
    return ['tel', 'url', 'search'].find(k => k === type || k === mode) || (searches(e) ? 'search' : 'text');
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
  // `asks`: a password or a code is wanted somewhere on the page, in sight or not, or its title or main heading
  // is a sign-in step's (approve it elsewhere, agree to something). Past so many fields nobody looked, so it may be.
  let examined = 0, asks = false;
  let focus = active instanceof HTMLIFrameElement || active instanceof HTMLFrameElement ? 'frame' : active && usable(active) ? 'field' : '';
  for (let i = 0; i < roots.length && i < 500; i++) for (const e of qsa(roots[i], '*')) {
    const shadow = shadowOf.call(e);
    if (shadow) roots.push(shadow);
    if (examined >= 300 || !(e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement || e === active || attr.call(e, 'contenteditable') !== null) || !usable(e)) continue;
    if (++examined >= 300) asks = true;
    const b = boxOf.call(e);
    if (b.width < 4 || b.height < 4 || !Element.prototype.checkVisibility.call(e, { visibilityProperty: true })) continue;
    if (kind(e) === 'password' || kind(e) === 'code') asks = true;
    if (fields.length >= 60 || !inView(b) || !onTop(e, b)) continue;
    const near = labels(e).slice(0, 2).map(l => boxOf.call(l)).filter(inView).map(round);
    fields.push({ box: round(b), kind: kind(e), ...(card(e) ? { card: true } : {}), ...(aside(e) ? { aside: true } : {}), ...(digits(e) ? { digits: true } : {}), ...(near.length ? { near } : {}), ...(e instanceof HTMLInputElement ? {} : { lines: true }), ...(e === active ? { focus: true } : {}) });
  }
  if (self === top) {
    const heads = [get(Document.prototype, 'title').call(document), ...[...qsa(document, 'h1')].slice(0, 5).map(h => get(Node.prototype, 'textContent').call(h))];
    asks ||= heads.some(text => /\b(log|sign)(ging)?[ -]?(in|on)\b|\bverif(y|ying|ication)\b|\b(two|2|multi)[ -]?(step|factor)|authenticat|\bapprov(e|al)\b|captcha|passkey|confirm (it|that|your)|(check|open) your (phone|email|device)|recover|security check|stay signed in|your (device|pin)\b|\blocked\b|unusual|suspicious|rules of use|terms of/i.test(text.slice(0, 300)));
  }
  return { fields, focus, asks, view: [innerWidth, innerHeight] };
}