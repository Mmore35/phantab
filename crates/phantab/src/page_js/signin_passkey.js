()=>{
  // phantab's own (THREAT-MODEL SR-93): the one visible control on the page that signs in with a passkey, or null. Read through the prototypes, as every sign-in script reads (SR-34).
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,attr=Element.prototype.getAttribute,contains=Node.prototype.contains,tagOf=get(Element.prototype,'tagName'),connected=get(Node.prototype,'isConnected'),closest=Element.prototype.closest,visible=Element.prototype.checkVisibility,rectOf=Element.prototype.getBoundingClientRect;
  const inner=el=>el instanceof HTMLElement?get(HTMLElement.prototype,'innerText').call(el):'',valueOf=el=>get(HTMLInputElement.prototype,'value').call(el);
  const ASK=/passkey|security key|face id|touch id|fingerprint|windows hello/;
  const NOT=/create|add|set ?up|register|manage|learn|about|remove|delete|what|without|instead|another|other|different|password|more options/;
  const label=el=>((tagOf.call(el)==='INPUT'?valueOf(el):inner(el))||attr.call(el,'aria-label')||attr.call(el,'title')||'').replace(/\s+/g,' ').trim().toLowerCase();
  const shows=el=>{if(!connected.call(el)||closest.call(el,'[aria-hidden="true"],[inert]')||!visible.call(el,{opacityProperty:true,visibilityProperty:true}))return false;const b=rectOf.call(el);return b.width>=2&&b.height>=2;};
  const off=el=>attr.call(el,'disabled')!==null||attr.call(el,'aria-disabled')==='true';
  const found=[...Document.prototype.querySelectorAll.call(document,'button,[role="button"],input[type="button"],input[type="submit"]')].filter(el=>{const t=label(el);return t.length>0&&t.length<=80&&ASK.test(t)&&!NOT.test(t)&&shows(el)&&!off(el);});
  const outer=found.filter(el=>!found.some(o=>o!==el&&contains.call(o,el)));
  return outer.length===1?outer[0]:null;
}
