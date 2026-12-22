() => {
  // null while the document loads or shows that it is working (a visible aria-busy element), else its
  // element count and the length of its text, open shadow roots included (the first 500, as a snapshot
  // reads), which hold still once it has stopped changing. A length, not the text: a clock that ticks from
  // 0:59 to 0:58 has not changed the page. It only reads, and through the prototypes, which markup cannot
  // shadow (THREAT-MODEL SR-34).
  const get = (proto, name) => Object.getOwnPropertyDescriptor(proto, name).get;
  const shadowOf = get(Element.prototype, 'shadowRoot'), textOf = get(Node.prototype, 'textContent');
  const all = (root, s) => (root === document ? Document : DocumentFragment).prototype.querySelectorAll.call(root, s);
  const seen = e => Element.prototype.getClientRects.call(e).length && getComputedStyle(e).visibility !== 'hidden';
  if (get(Document.prototype, 'readyState').call(document) !== 'complete') return null;
  const top = get(Document.prototype, 'documentElement').call(document), roots = [document];
  let elements = 0, text = 0;
  for (let i = 0; i < roots.length && i < 500; i++) {
    for (const e of all(roots[i], '[aria-busy="true"]')) if (seen(e)) return null;
    const here = all(roots[i], '*'), holder = i ? roots[i] : top;
    elements += here.length;
    text += holder ? textOf.call(holder).length : 0;
    for (const e of here) {
      const shadow = shadowOf.call(e);
      if (shadow) roots.push(shadow);
    }
  }
  return [elements, text];
}