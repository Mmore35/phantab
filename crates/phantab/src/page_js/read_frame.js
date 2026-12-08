(values,textFrom,skip)=>{
  const roots=[document];
  // phantab: through the prototypes, never a document's or a form's own properties, which markup such as <img name=body> or <img name=querySelectorAll> shadows, nor a <form role=button>'s, which its fields shadow.
  const get=(p,k)=>Object.getOwnPropertyDescriptor(p,k).get,shadowOf=get(Element.prototype,'shadowRoot'),tagOf=get(Element.prototype,'tagName'),idOf=get(Element.prototype,'id'),attr=Element.prototype.getAttribute,rects=Element.prototype.getClientRects,doc=k=>get(Document.prototype,k).call(document);
  const qsa=(r,s)=>(r instanceof Document?Document.prototype:DocumentFragment.prototype).querySelectorAll.call(r,s),inner=el=>el instanceof HTMLElement?get(HTMLElement.prototype,'innerText').call(el):undefined;
  for(let i=0;i<roots.length&&i<500;i++)for(const el of qsa(roots[i],'*')){const s=shadowOf.call(el);if(s)roots.push(s);}
  // phantab: a text field's value, asked for only at parity (THREAT-MODEL R8): never a password's, nor a field the page marks as a password, card or code, nor any field of a form that holds a card, a code, a new password or two passwords, nor one whose name or id has a secret's word in it. Read through the prototypes, and cut at 200.
  // phantab: words, not letters anywhere in the name. An airline's passengerName and passportNumber, a businessName (it holds "ssn"), a secretary and a cardholderName are a form's ordinary fields; userPassword, user_pass, otpCode, client_secret, cardNumber, cc-number, cvv2 and ssn are not. A name is cut at case changes and at anything that is not a letter, and a word counts when it is a secret's word (HIDE), or is card or cc followed by num, number, no or nr.
  const SECRET=/(^|\s)(cc-[\w-]*|one-time-code|new-password|current-password)(\s|$)/i,HIDE=/^passe$|passwor|passwd|passcode|passphrase|pwd|cvv|cvc|secret(?!ar)|cardnum|^otp|otp$|^ssn|ssn$|(?<!by|com|over|under|sur|tres)pass$|^(card|cc)(no|nr)$|^ccnum/,TEXTUAL=['text','search','email','url','tel','number','date','datetime-local','month','week','time'];
  const words=s=>s.replace(/([a-z\d])([A-Z])/g,'$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g,'$1 $2').toLowerCase().split(/[^a-z]+/).filter(Boolean);
  const named=s=>{const w=words(s);return w.some((x,i)=>HIDE.test(x)||(/^(card|cc)$/.test(x)&&/^(num|number|no|nr)$/.test(w[i+1]||'')));};
  const secretForm=f=>!!f&&(!!Element.prototype.querySelector.call(f,'input[autocomplete*="cc-"],input[autocomplete*="new-password"],input[autocomplete*="one-time-code"]')||Element.prototype.querySelectorAll.call(f,'input[type=password]').length>=2);
  const shown=el=>{const input=el instanceof HTMLInputElement,proto=input?HTMLInputElement.prototype:el instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:null;if(!proto||(input&&!TEXTUAL.includes(get(proto,'type').call(el))))return {};if(SECRET.test(attr.call(el,'autocomplete')||'')||named(attr.call(el,'name')||'')||named(idOf.call(el)||'')||secretForm(get(proto,'form').call(el)))return {};const v=get(proto,'value').call(el);return v?{value:v.slice(0,200)}:{};};
  const text=[inner(doc('body'))||''],found=[];
  roots.forEach((root,i)=>{
    if(i)for(const child of root.children)if(rects.call(child).length&&!['STYLE','SCRIPT','LINK','SLOT'].includes(tagOf.call(child))&&inner(child))text.push(inner(child));
    for(const el of qsa(root,'a,button,input,select,textarea,[role="button"],[role="link"],[role="combobox"],[role="option"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"]')){
      const box=rects.call(el)[0];if(box)found.push({el,box,inShadow:i>0});
    }
  });
  // phantab: reading on (browser_snapshot's textFrom and elementsFrom). Past 180 the order is every control, then every link; skip is how many of each to pass over, and textFrom where the text goes on. Both lists and the whole text are counted, so the caller can say what is left.
  const isLink=f=>tagOf.call(f.el).toLowerCase()==='a',controls=found.filter(f=>!isLink(f)),links=found.filter(isLink),from=n=>Number.isInteger(n)&&n>0?n:0;
  const kept=Array.isArray(skip)?[...controls.slice(from(skip[0])),...links.slice(from(skip[1]))].slice(0,180):found.length>180?[...controls,...links].slice(0,180):found;
  const elements=kept.map(({el,box,inShadow})=>{
    const x=Math.round(box.x+box.width/2),y=Math.round(box.y+box.height/2);
    const tag=tagOf.call(el);
    return {tag:tag.toLowerCase(),id:idOf.call(el)||undefined,name:attr.call(el,'name')||undefined,type:attr.call(el,'type')||undefined,text:((tag==='TEXTAREA'?'':inner(el))||attr.call(el,'aria-label')||attr.call(el,'placeholder')||'').slice(0,160),href:tag==='A'?el.href:undefined,...(el instanceof HTMLInputElement&&get(HTMLInputElement.prototype,'checked').call(el)?{checked:true}:{}),...(el instanceof HTMLSelectElement?{selected:Array.prototype.map.call(get(HTMLSelectElement.prototype,'selectedOptions').call(el),o=>get(HTMLOptionElement.prototype,'label').call(o)).join(', ')}:{}),...(values===true?shown(el):{}),x,y,...(inShadow?{inShadow:true}:{}),...(x<0||y<0||x>=innerWidth||y>=innerHeight?{offscreen:true}:{})};
  });
  // phantab: a cut never ends on half a character (the first unit of a pair), so the next read starts on a whole one.
  const whole=text.join('\n'),at=from(textFrom);let part=whole.slice(at,at+18000);if(/[\uD800-\uDBFF]$/.test(part))part=part.slice(0,-1);
  return {title:doc('title'),text:part,textLength:whole.length,elements,omitted:found.length-kept.length,controls:controls.length,links:links.length,view:[innerWidth,innerHeight],shadowRoots:roots.length-1};
}