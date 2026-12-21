() => {
  // null while the document loads or shows that it is working (a visible aria-busy element), else its
  // element count and the length of its text, which hold still once it has stopped changing. A length, not
  // the text: a clock that ticks from 0:59 to 0:58 has not changed the page. It only reads, and through
  // the prototypes, which markup cannot shadow (THREAT-MODEL SR-34).
  const get = (proto, name, of) => Object.getOwnPropertyDescriptor(proto, name).get.call(of);
  const all = s => Document.prototype.querySelectorAll.call(document, s);
  if (get(Document.prototype, 'readyState', document) !== 'complete') return null;
  for (const e of all('[aria-busy="true"]')) if (Element.prototype.getClientRects.call(e).length) return null;
  const root = get(Document.prototype, 'documentElement', document);
  return [all('*').length, root ? get(Node.prototype, 'textContent', root).length : 0];
}