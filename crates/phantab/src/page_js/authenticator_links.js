()=>{
  // phantab's own (browser_save_authenticator): the authenticator links of a two-factor setup page, open shadow roots included, read through the prototypes as the sweeps read. Only their targets, never the page's text: a key written out on a page says nothing about what it is for.
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,shadowOf=get(Element.prototype,'shadowRoot'),attr=Element.prototype.getAttribute;
  const qsa=(r,s)=>(r instanceof Document?Document.prototype:DocumentFragment.prototype).querySelectorAll.call(r,s);
  const roots=[document];for(let i=0;i<roots.length&&i<500;i++)for(const el of qsa(roots[i],'*')){const s=shadowOf.call(el);if(s)roots.push(s);}
  const links=roots.flatMap(root=>[...qsa(root,'a')].map(a=>(attr.call(a,'href')||'').trim()));
  return links.filter(h=>h.length<=4300&&/^otpauth:/i.test(h)).slice(0,20);
}