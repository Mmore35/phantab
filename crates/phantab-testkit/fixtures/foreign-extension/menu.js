// Bitwarden 2026.10's inline menu pattern: a button and a list element, each a closed
// shadow root holding an iframe of this extension's dynamic page, made once; appended to
// the body on a field's focus or click (a hidden page's click does not focus) and removed
// on blur. ?autoclose=<ms> removes them after a delay, as a click elsewhere does; ?sticky
// keeps them through blur until then; ?reinit makes fresh elements on every focus, as
// Bitwarden's re-init (on its login or a setting change) does once, and ?reinit=<n> on the
// first n focuses only; ?after=<ms> opens them that long after the focus, as Bitwarden
// does (23 to 50 ms), if the field still has it. ?closes=<ms> removes them that long after the
// blur, as Bitwarden does, which asks its background page first. ?busy=<ms> keeps the page's own
// thread busy that long as the menu opens, or with ?nth=<n> the nth time it opens, and
// leaves data-menu-busy on the page's root.
// Runs from document start, so a field a page focuses while it loads opens the menu during
// the navigation.
const query = new URLSearchParams(location.search);
let elements = null;
let shown = 0;
let fresh = query.has('reinit') ? Number(query.get('reinit')) || Infinity : 0;
function make(tag) {
  const host = document.createElement(tag);
  const frame = document.createElement('iframe');
  // As Bitwarden's has; Chrome loads such a frame in a partition of its own.
  frame.setAttribute('credentialless', '');
  frame.src = chrome.runtime.getURL('overlay/menu.html');
  host.attachShadow({mode: 'closed'}).append(frame);
  return host;
}
const show = () => {
  if (fresh > 0 && !elements?.[0].isConnected) {
    fresh--;
    elements = null;
  }
  elements ||= [make('phantab-test-menu-button'), make('phantab-test-menu-list')];
  for (const host of elements) if (!host.isConnected) document.body.append(host);
  if (++shown === Number(query.get('nth') ?? 1) && query.has('busy')) {
    document.documentElement.dataset.menuBusy = '';
    for (const end = Date.now() + Number(query.get('busy')); Date.now() < end;);
  }
  if (query.has('autoclose')) setTimeout(() => elements?.forEach(host => host.remove()), Number(query.get('autoclose')));
};
const open = event => {
  const field = event.target;
  if (field.tagName !== 'INPUT') return;
  if (!query.has('after')) return show();
  setTimeout(() => { if (field.getRootNode().activeElement === field) show(); }, Number(query.get('after')));
};
for (const type of ['focusin', 'click']) document.addEventListener(type, open, true);
document.addEventListener('focusout', () => {
  const close = () => elements?.forEach(host => host.remove());
  if (query.has('closes')) setTimeout(close, Number(query.get('closes')));
  else if (!query.has('sticky')) close();
}, true);
