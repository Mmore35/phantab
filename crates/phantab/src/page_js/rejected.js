() => {
  // Whether the main document says the site rejected its check: a retry control (a button, a link, a
  // submit) with one of the phrases in its own text or in a short block around it. Read only, from the
  // main document and never a challenge frame's (THREAT-MODEL SR-68, SR-102). Text runs anywhere else on
  // a long page are not counted: a block over 300 characters is the page, not the message.
  const says = /\b(?:couldn'?t verify|could not verify|verification failed|verification expired|try again|please retry|something went wrong)\b/;
  // A solved check is no rejection, whatever words stand beside it: reloading would throw the solve away.
  // Solved is a provider's response field with a value (only its length is read), or a ticked "I am human" box.
  const fields = [...document.querySelectorAll('textarea[name="g-recaptcha-response"],textarea[name="h-captcha-response"],input[name="cf-turnstile-response"]')];
  if (fields.some(f => f.value.length > 0)) return false;
  const human = /\b(i am|i.m) (a )?human\b|\b(i am|i.m) not a (ro)?bot\b/;
  const flat = t => String(t ?? '').replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, ' ').trim().toLowerCase();
  const seen = e => { const b = e.getBoundingClientRect(); if (!(b.width > 0 && b.height > 0)) return false; const c = getComputedStyle(e); return c.visibility !== 'hidden' && c.display !== 'none'; };
  for (const b of document.querySelectorAll('input[type="checkbox"]:checked,[role="checkbox"][aria-checked="true"]')) {
    const words = [b.getAttribute('aria-label'), b.innerText, ...[...(b.labels || [])].map(l => l.innerText)];
    for (const id of (b.getAttribute('aria-labelledby') || '').split(/\s+/)) if (id) words.push(document.getElementById(id)?.innerText);
    for (let p = b.parentElement, i = 0; p && i < 3; p = p.parentElement, i++) {
      const t = flat(p.innerText); if (t.length > 80) break; words.push(t);
    }
    if (words.some(t => human.test(flat(t)))) return false;
  }
  const controls = [...document.querySelectorAll('button,a[href],input[type="button"],input[type="submit"],[role="button"]')].filter(seen);
  for (const c of controls) {
    for (let p = c, i = 0; p && i < 4; p = p.parentElement, i++) {
      const text = flat(p === c && c.tagName === 'INPUT' ? c.value : p.innerText);
      if (text.length > 300) break;
      if (says.test(text)) return true;
    }
  }
  return false;
}